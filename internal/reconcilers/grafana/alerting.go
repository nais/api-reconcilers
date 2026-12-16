package grafana_reconciler

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	grafanaprovisioning "github.com/grafana/grafana-openapi-client-go/client/provisioning"
	"github.com/grafana/grafana-openapi-client-go/models"
	"github.com/nais/api/pkg/apiclient"
	"github.com/nais/api/pkg/apiclient/iterator"
	"github.com/nais/api/pkg/apiclient/protoapi"
	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type alertingDelete struct {
	ctx  context.Context
	slug string
	log  logrus.FieldLogger
	done chan error
}

func (r *grafanaReconciler) markAlertingDirty() {
	if r.flags.EnableGrafanaAlerts {
		select {
		case r.alertingDirty <- struct{}{}:
		default:
		}
	}
}

func (r *grafanaReconciler) RunAlerting(ctx context.Context, client *apiclient.APIClient, log logrus.FieldLogger) {
	r.runAlerting(ctx, func(ctx context.Context) error {
		return r.syncAlerting(ctx, client, log)
	}, log)
}

func (r *grafanaReconciler) runAlerting(ctx context.Context, sync func(context.Context) error, log logrus.FieldLogger) {
	r.markAlertingDirty()
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	var retry *time.Timer
	defer func() {
		if retry != nil {
			retry.Stop()
		}
	}()
	backoff := time.Second
	for ctx.Err() == nil {
		dirty := r.alertingDirty
		var retryC <-chan time.Time
		if retry != nil {
			dirty = nil
			retryC = retry.C
		}
		select {
		case <-ctx.Done():
			return
		case req := <-r.alertingDeletes:
			req.done <- r.deleteTeam(req.ctx, req.slug, req.log)
			continue
		case <-ticker.C:
			r.markAlertingDirty()
			continue
		case <-retryC:
			retry = nil
			select {
			case <-r.alertingDirty:
			default:
			}
		case <-dirty:
		}

		runCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		err := sync(runCtx)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.WithError(err).WithField("retry_in", backoff).Error("Grafana alerting reconciliation failed")
			retry = time.NewTimer(backoff)
			backoff = min(2*backoff, time.Minute)
		} else {
			backoff = time.Second
		}
	}
}

func (r *grafanaReconciler) syncAlerting(ctx context.Context, client *apiclient.APIClient, log logrus.FieldLogger) error {
	reconcilers := iterator.New(ctx, 100, func(limit, offset int64) (*protoapi.ListReconcilersResponse, error) {
		return client.Reconcilers().List(ctx, &protoapi.ListReconcilersRequest{Limit: limit, Offset: offset})
	})
	enabled := false
	for reconcilers.Next() {
		rec := reconcilers.Value()
		if rec.GetName() == r.Name() {
			enabled = rec.GetEnabled()
		}
	}
	if err := reconcilers.Err(); err != nil {
		return fmt.Errorf("checking if Grafana reconciliation is enabled: %w", err)
	}
	if !enabled {
		return nil
	}

	teams := iterator.New(ctx, 100, func(limit, offset int64) (*protoapi.ListTeamsResponse, error) {
		return client.Teams().List(ctx, &protoapi.ListTeamsRequest{Limit: limit, Offset: offset})
	})
	desired := make(map[string][]*protoapi.TeamEnvironment)
	seen := make(map[string]bool)
	for teams.Next() {
		team := teams.Value()
		slug := team.GetSlug()
		if slug == "" || seen[slug] {
			return fmt.Errorf("invalid or duplicate team slug %q", slug)
		}
		seen[slug] = true
		if team.DeleteKeyConfirmedAt != nil {
			continue
		}
		environments, err := r.getTeamEnvironments(ctx, client, slug)
		if err != nil {
			return fmt.Errorf("listing Grafana alerting environments for %s: %w", slug, err)
		}
		desired[slug] = environments
	}
	if err := teams.Err(); err != nil {
		return fmt.Errorf("listing teams for Grafana alerting: %w", err)
	}
	return r.syncAlertingSnapshot(ctx, desired, func(slug string) error {
		resp, err := client.Teams().Get(ctx, &protoapi.GetTeamRequest{Slug: slug})
		if status.Code(err) == codes.NotFound {
			return nil
		}
		if err != nil {
			return fmt.Errorf("confirming deletion of team %q: %w", slug, err)
		}
		if resp.GetTeam().GetSlug() != slug || resp.GetTeam().GetDeleteKeyConfirmedAt() == nil {
			return fmt.Errorf("cannot prune resources for team %q omitted from the team listing", slug)
		}
		return nil
	}, log)
}

func (r *grafanaReconciler) syncAlertingSnapshot(ctx context.Context, teams map[string][]*protoapi.TeamEnvironment, confirmDeleted func(string) error, log logrus.FieldLogger) (retErr error) {
	channels := make(map[string]string)
	teamRoutes := make(map[string][]*models.Route, len(teams))
	for slug, environments := range teams {
		for _, env := range environments {
			if env == nil || (env.SlackAlertsChannel != "" && env.EnvironmentName == "") {
				return fmt.Errorf("team %s has an invalid alerting environment", slug)
			}
			if env.SlackAlertsChannel == "" {
				continue
			}
			name := buildContactPointName(slug, env.EnvironmentName)
			if _, exists := channels[name]; exists {
				return fmt.Errorf("duplicate desired contact point %q", name)
			}
			channels[name] = env.SlackAlertsChannel
		}
		teamRoutes[slug] = r.buildNotificationRoutes(slug, environments, log)
	}

	tree, err := r.readPolicyTree()
	if err != nil {
		return err
	}
	if err := notificationRouteReceivers(tree, make(map[string]bool)); err != nil {
		return err
	}
	for i, route := range tree.Routes {
		for slug := range teamRoutes {
			matches, err := routeMatchesTeam(route, slug)
			if err != nil {
				return err
			}
			if matches && legacyTeamNotificationRoute(route, slug) {
				log.WithFields(logrus.Fields{"team": slug, "receiver": route.Receiver, "policy_index": i, "continue": route.Continue}).
					Warn("Legacy Grafana notification policy retained; remove it after verifying the new team routes")
			}
		}
	}
	points, err := r.provisioning.GetContactpoints(grafanaprovisioning.NewGetContactpointsParamsWithContext(ctx))
	if err != nil {
		return fmt.Errorf("listing Grafana contact points: %w", err)
	}
	if points == nil {
		return fmt.Errorf("listing Grafana contact points: empty response")
	}
	existing := make(map[string][]*models.EmbeddedContactPoint)
	existingUIDs := make(map[string]bool, len(points.Payload))
	for _, point := range points.Payload {
		if point == nil || point.Name == "" || point.UID == "" {
			return fmt.Errorf("invalid Grafana contact point")
		}
		existing[point.Name] = append(existing[point.Name], point)
		existingUIDs[point.UID] = true
	}
	maps.DeleteFunc(r.appliedWebhooks, func(uid string, _ [sha256.Size]byte) bool { return !existingUIDs[uid] })

	if err := verifyPruneCandidates(tree, teamRoutes, channels, existing, confirmDeleted); err != nil {
		return err
	}
	if len(channels) != 0 {
		if err := r.createNotificationTemplates(ctx); err != nil {
			return err
		}
	}
	planned, rejected := planAlertingTree(tree, teamRoutes, func(routes []*models.Route) error {
		for _, route := range routes {
			name := route.Receiver
			if err := r.applyContactPoint(ctx, name, channels[name], existing[name]); err != nil {
				return fmt.Errorf("reconciling contact point %q: %w", name, err)
			}
		}
		return nil
	})
	defer func() {
		for _, slug := range slices.Sorted(maps.Keys(rejected)) {
			err := rejected[slug]
			log.WithField("team", slug).WithError(err).Warn("Keeping existing Grafana alerting policies for team")
			retErr = errors.Join(retErr, fmt.Errorf("reconciling Grafana alerting for %s: %w", slug, err))
		}
	}()
	if usesDiscardTiming(planned) {
		if err := r.ensureDiscardMuteTiming(ctx); err != nil {
			return err
		}
	}

	r.metricPolicyTreeSize.Record(ctx, int64(len(planned.Routes)))
	if !reflect.DeepEqual(tree, planned) {
		latest, err := r.readPolicyTree()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(tree, latest) {
			return fmt.Errorf("policy tree changed during Grafana reconciliation")
		}
		planned.Provenance = models.Provenance("api")
		if _, err := r.provisioning.PutPolicyTree(&grafanaprovisioning.PutPolicyTreeParams{Body: planned, Context: ctx}); err != nil {
			r.metricPolicyTreeUpdatesFailed.Add(ctx, 1)
			return fmt.Errorf("updating Grafana policy tree: %w", err)
		}
		r.metricPolicyTreeUpdates.Add(ctx, 1)
	}

	var stale []*models.EmbeddedContactPoint
	for _, name := range slices.Sorted(maps.Keys(existing)) {
		if _, desired := channels[name]; !desired && isStaleContactPoint(name, rejected) {
			stale = append(stale, existing[name]...)
		}
	}
	if len(stale) == 0 {
		return nil
	}
	current, err := r.readPolicyTree()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(planned, current) {
		return fmt.Errorf("policy tree changed before Grafana contact point cleanup")
	}
	return r.deleteUnusedContactPoints(ctx, current, stale, log)
}

func isStaleContactPoint(name string, rejected map[string]error) bool {
	if !strings.HasPrefix(name, "team-") {
		return false
	}
	for slug := range rejected {
		if strings.HasPrefix(name, "team-"+slug+"-") {
			return false
		}
	}
	return true
}

func verifyPruneCandidates(tree *models.Route, teams map[string][]*models.Route, channels map[string]string, points map[string][]*models.EmbeddedContactPoint, confirmDeleted func(string) error) error {
	missing := make(map[string]bool)
	for _, route := range tree.Routes {
		if slug := generatedRouteTeam(route); slug != "" {
			if _, ok := teams[slug]; !ok {
				missing[slug] = true
			}
		}
	}
	for name := range points {
		if _, ok := channels[name]; ok || !strings.HasPrefix(name, "team-") {
			continue
		}
		name = strings.TrimPrefix(name, "team-")
		for i := 1; i < len(name)-1; i++ {
			if name[i] == '-' {
				if _, ok := teams[name[:i]]; !ok {
					missing[name[:i]] = true
				}
			}
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(missing)) {
		if err := confirmDeleted(slug); err != nil {
			return err
		}
	}
	return nil
}

func (r *grafanaReconciler) readPolicyTree() (*models.Route, error) {
	resp, err := r.provisioning.GetPolicyTree()
	if err != nil {
		return nil, fmt.Errorf("reading Grafana policy tree: %w", err)
	}
	if resp == nil || resp.Payload == nil {
		return nil, fmt.Errorf("reading Grafana policy tree: empty response")
	}
	return resp.Payload, nil
}

func (r *grafanaReconciler) applyContactPoint(ctx context.Context, name, channel string, points []*models.EmbeddedContactPoint) error {
	kind := contactPointType
	want := &models.EmbeddedContactPoint{
		Name: name, UID: contactPointUID(name), Type: &kind, Settings: r.buildSlackContactPointSettings(channel),
	}
	digest := sha256.Sum256([]byte(r.slackWebhookURL))
	var err error
	if len(points) == 0 {
		_, err = r.provisioning.PostContactpoints(&grafanaprovisioning.PostContactpointsParams{Body: want, Context: ctx})
	} else {
		want.UID, err = existingContactPointUID(points, name, want.UID)
		if err != nil {
			return err
		}
		for _, stored := range points {
			if stored.UID != want.UID || stored.DisableResolveMessage != want.DisableResolveMessage {
				continue
			}
			settings, _ := stored.Settings.(map[string]any)
			if settings["url"] == "[REDACTED]" && r.appliedWebhooks[want.UID] == digest {
				settings = maps.Clone(settings)
				settings["url"] = r.slackWebhookURL
			}
			if reflect.DeepEqual(settings, want.Settings) {
				r.rememberWebhook(want.UID, digest)
				return nil
			}
		}
		_, err = r.provisioning.PutContactpoint(&grafanaprovisioning.PutContactpointParams{UID: want.UID, Body: want, Context: ctx})
	}
	if err != nil {
		r.metricContactPointsFailed.Add(ctx, 1, metric.WithAttributes(attribute.String("contact_point_name", name)))
	} else {
		r.rememberWebhook(want.UID, digest)
		if len(points) == 0 {
			r.metricContactPointsCreated.Add(ctx, 1, metric.WithAttributes(attribute.String("contact_point_name", name)))
		}
	}
	return err
}

func (r *grafanaReconciler) rememberWebhook(uid string, digest [sha256.Size]byte) {
	if r.appliedWebhooks == nil {
		r.appliedWebhooks = make(map[string][sha256.Size]byte)
	}
	r.appliedWebhooks[uid] = digest
}

func usesDiscardTiming(route *models.Route) bool {
	return slices.Contains(route.MuteTimeIntervals, discardMuteTiming) || slices.ContainsFunc(route.Routes, usesDiscardTiming)
}

func planAlertingTree(tree *models.Route, desired map[string][]*models.Route, apply func([]*models.Route) error) (*models.Route, map[string]error) {
	planned := *tree
	planned.Routes = slices.DeleteFunc(slices.Clone(tree.Routes), func(route *models.Route) bool {
		slug := generatedRouteTeam(route)
		_, active := desired[slug]
		return slug != "" && !active
	})
	rejected := make(map[string]error)
	for _, slug := range slices.Sorted(maps.Keys(desired)) {
		routes, err := planAlertingTeam(&planned, slug, desired[slug])
		if err == nil {
			err = apply(desired[slug])
		}
		if err != nil {
			rejected[slug] = err
			continue
		}
		planned.Routes = routes
	}
	if len(planned.Routes) == 0 && len(tree.Routes) != 0 {
		planned.Routes = nil
	}
	return &planned, rejected
}

func planAlertingTeam(tree *models.Route, slug string, desired []*models.Route) ([]*models.Route, error) {
	want := make(map[string]bool, len(desired))
	for _, route := range desired {
		want[route.Receiver] = true
	}
	matches, err := routeMatchesTeam(tree, slug)
	if err != nil {
		return nil, err
	}
	if matches || want[tree.Receiver] {
		return nil, fmt.Errorf("root Grafana policy conflicts with managed team %s", slug)
	}
	flat, nested := false, false
	routes := slices.DeleteFunc(slices.Clone(tree.Routes), func(route *models.Route) bool {
		if generatedRouteTeam(route) == slug && len(route.Routes) == 0 {
			flat = true
			return !want[route.Receiver]
		}
		return false
	})
	for i, route := range routes {
		if len(route.Routes) == 0 || generatedRouteTeam(route) != slug {
			continue
		}
		nested = true
		parent := *route
		parent.Routes = slices.DeleteFunc(slices.Clone(route.Routes), func(child *models.Route) bool {
			return child.Receiver != "" && !want[child.Receiver]
		})
		routes[i] = &parent
	}
	if flat && nested {
		return nil, fmt.Errorf("mixed flat and nested notification routes for team %s require manual migration", slug)
	}
	if flat {
		additions, err := routesToAdd(routes, desired, slug)
		return append(routes, additions...), err
	}
	if !nested && len(desired) == 0 {
		return routes, nil
	}
	updated, err := planTeamNotificationRoutes(routes, desired, slug)
	if len(updated) == 0 {
		updated = routes
	}
	return updated, err
}

func generatedRouteTeam(route *models.Route) string {
	for _, matcher := range route.ObjectMatchers {
		if len(matcher) == 3 && matcher[0] == "team" && matcher[1] == "=" && reconciledTeamNotificationRoute(route, matcher[2]) {
			return matcher[2]
		}
	}
	return ""
}
