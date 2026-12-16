package grafana_reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	grafanaprovisioning "github.com/grafana/grafana-openapi-client-go/client/provisioning"
	"github.com/grafana/grafana-openapi-client-go/models"
	"github.com/nais/api-reconcilers/internal/cmd/reconciler/config"
	"github.com/nais/api/pkg/apiclient/protoapi"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/mock"
)

func expectDiscardMuteTiming(provisioning *MockProvisioningClientService) {
	provisioning.EXPECT().GetMuteTimingsWithParams(mock.Anything).Return(&grafanaprovisioning.GetMuteTimingsOK{
		Payload: models.MuteTimings{{
			Name: discardMuteTiming,
			TimeIntervals: []*models.TimeIntervalItem{{
				Times: []*models.TimeIntervalTimeRange{{StartTime: "00:00", EndTime: "24:00"}},
			}},
		}},
	}, nil)
}

func TestTeamNotificationHierarchy(t *testing.T) {
	log, _ := test.NewNullLogger()
	reconciler := &grafanaReconciler{}
	environments := []*protoapi.TeamEnvironment{
		{EnvironmentName: "dev-gcp", SlackAlertsChannel: "#traktor-dev"},
		{EnvironmentName: "prod-gcp", SlackAlertsChannel: "#traktor-prod"},
		{EnvironmentName: "dev-fss", SlackAlertsChannel: "#traktor-dev"},
		{EnvironmentName: "prod-fss", SlackAlertsChannel: "#traktor-prod"},
		{EnvironmentName: "unused"},
	}
	flat := reconciler.buildNotificationRoutes("traktor", environments, log)
	before := &models.Route{Receiver: "before", Continue: true, Routes: []*models.Route{{Receiver: "nested"}}}
	after := &models.Route{Receiver: "after", MuteTimeIntervals: []string{"night"}}
	existing := append([]*models.Route{before}, flat...)
	existing = append(existing, after)
	snapshot, err := json.Marshal(existing)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := planTeamNotificationRoutes(existing, flat, "traktor")
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 3 || planned[0] != before || planned[2] != after {
		t.Fatalf("unrelated route order changed: %+v", planned)
	}
	parent := planned[1]
	if !reflect.DeepEqual(parent.ObjectMatchers, models.ObjectMatchers{{"team", "=", "traktor"}}) ||
		parent.Receiver != "" || parent.Continue || len(parent.Routes) != 5 {
		t.Fatalf("unexpected team parent: %+v", parent)
	}
	for i, env := range environments[:4] {
		child := parent.Routes[i]
		if !reflect.DeepEqual(child.ObjectMatchers, models.ObjectMatchers{{"env", "=", env.EnvironmentName}}) ||
			child.Receiver != "team-traktor-"+env.EnvironmentName ||
			child.Continue || len(child.MuteTimeIntervals) != 0 ||
			!reflect.DeepEqual(child.GroupBy, flat[i].GroupBy) ||
			child.GroupWait != flat[i].GroupWait || child.GroupInterval != flat[i].GroupInterval ||
			child.RepeatInterval != flat[i].RepeatInterval {
			t.Fatalf("unexpected environment child: %+v", child)
		}
	}
	fallback := parent.Routes[4]
	if !sameNotificationRoute(fallback, &models.Route{MuteTimeIntervals: []string{discardMuteTiming}}) {
		t.Fatalf("unexpected discard fallback: %+v", fallback)
	}
	for _, env := range []string{"", "unknown", "unused"} {
		for _, child := range parent.Routes[:4] {
			if child.ObjectMatchers[0][2] == env {
				t.Fatalf("environment %q must reach the muted fallback", env)
			}
		}
	}
	afterSnapshot, err := json.Marshal(existing)
	if err != nil || string(snapshot) != string(afterSnapshot) {
		t.Fatal("planning mutated the original tree")
	}
	again, err := planTeamNotificationRoutes(planned, flat, "traktor")
	if err != nil || again != nil {
		t.Fatalf("unchanged hierarchy should not be rewritten: %v, %v", again, err)
	}

	t.Run("adds environments before the fallback without mutating the parent", func(t *testing.T) {
		initial, err := planTeamNotificationRoutes(nil, flat[:1], "traktor")
		if err != nil {
			t.Fatal(err)
		}
		updated, err := planTeamNotificationRoutes(initial, flat, "traktor")
		if err != nil || len(updated) != 1 || len(updated[0].Routes) != 5 ||
			len(initial[0].Routes) != 2 || updated[0].Routes[0] != initial[0].Routes[0] {
			t.Fatalf("unexpected added environments: %+v, %v", updated, err)
		}
	})

	t.Run("team without channels discards all policy routed alerts", func(t *testing.T) {
		planned, err := planTeamNotificationRoutes(nil, nil, "traktor")
		if err != nil || len(planned) != 1 || len(planned[0].Routes) != 1 ||
			!sameNotificationRoute(planned[0].Routes[0], fallback) {
			t.Fatalf("unexpected fallback-only parent: %+v, %v", planned, err)
		}
	})
}

func TestTeamNotificationHierarchyConflicts(t *testing.T) {
	log, _ := test.NewNullLogger()
	desired := (&grafanaReconciler{}).buildNotificationRoutes("idm", []*protoapi.TeamEnvironment{
		{EnvironmentName: "dev-gcp", SlackAlertsChannel: "#idm"},
		{EnvironmentName: "prod-gcp", SlackAlertsChannel: "#idm"},
	}, log)
	nested, err := planTeamNotificationRoutes(nil, desired, "idm")
	if err != nil {
		t.Fatal(err)
	}
	withoutFallback := *nested[0]
	withoutFallback.Routes = withoutFallback.Routes[:2]
	changedParent := *nested[0]
	changedParent.Continue = true
	changedChild := *nested[0]
	changedChild.Routes = slices.Clone(changedChild.Routes)
	child := *changedChild.Routes[0]
	child.GroupWait = "1m"
	changedChild.Routes[0] = &child
	duplicateChild := *nested[0]
	duplicateChild.Routes = []*models.Route{nested[0].Routes[0], nested[0].Routes[0], nested[0].Routes[2]}
	changedReceiver := *desired[0]
	changedReceiver.Receiver = "manual"
	changedNestedReceiver := *nested[0]
	changedNestedReceiver.Routes = slices.Clone(nested[0].Routes)
	nestedChild := *nested[0].Routes[0]
	nestedChild.Receiver = "manual"
	changedNestedReceiver.Routes[0] = &nestedChild
	tests := []struct {
		name     string
		existing []*models.Route
		desired  []*models.Route
	}{
		{"missing fallback", []*models.Route{&withoutFallback}, desired},
		{"changed parent", []*models.Route{&changedParent}, desired},
		{"changed child", []*models.Route{&changedChild}, desired},
		{"changed flat receiver", []*models.Route{&changedReceiver}, desired},
		{"changed nested receiver", []*models.Route{&changedNestedReceiver}, desired},
		{"legacy parent references generated receiver", []*models.Route{{
			Receiver: "manual", ObjectMatchers: models.ObjectMatchers{{"team", "=", "idm"}},
			Routes: []*models.Route{{Receiver: desired[0].Receiver}},
		}}, desired},
		{"legacy parent uses reconciler fallback", []*models.Route{{
			Receiver: "manual", ObjectMatchers: models.ObjectMatchers{{"team", "=", "idm"}},
			MuteTimeIntervals: []string{discardMuteTiming},
		}}, desired},
		{"duplicate parent", []*models.Route{nested[0], nested[0]}, desired},
		{"duplicate child", []*models.Route{&duplicateChild}, desired},
		{"removed environment", nested, desired[:1]},
		{"all environments removed", nested, nil},
		{"mixed layouts", []*models.Route{nested[0], desired[0]}, desired},
		{"interleaved flat routes", []*models.Route{desired[0], {Receiver: "manual"}, desired[1]}, desired},
		{"receiver reused outside team", []*models.Route{nested[0], {Receiver: desired[0].Receiver}}, desired},
		{"receiver reused in nested unrelated route", []*models.Route{nested[0], {Routes: []*models.Route{{Receiver: desired[0].Receiver}}}}, desired},
		{"nested team parent", []*models.Route{{Routes: nested}}, desired},
		{"duplicate desired environment", nil, []*models.Route{desired[0], desired[0]}},
		{"nil route", []*models.Route{nil}, desired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := planTeamNotificationRoutes(tt.existing, tt.desired, "idm"); err == nil {
				t.Fatal("expected manual migration conflict")
			}
		})
	}
}

func TestLegacyTeamNotificationPolicyCoexistence(t *testing.T) {
	for _, tt := range []struct {
		name   string
		team   string
		legacy []*models.Route
	}{
		{
			name: "tsm stopping", team: "tsm",
			legacy: []*models.Route{{
				Receiver: "TSM Spam", ObjectMatchers: models.ObjectMatchers{{"team", "=", "tsm"}},
				Routes: []*models.Route{
					{Receiver: "TSM Panic", ObjectMatchers: models.ObjectMatchers{{"severity", "=", "panic"}}, RepeatInterval: "10m"},
					{Receiver: "TSM Watch", ObjectMatchers: models.ObjectMatchers{{"severity", "=", "watch"}}},
				},
			}},
		},
		{
			name: "tsm continuing", team: "tsm",
			legacy: []*models.Route{{
				Receiver: "TSM Spam", Continue: true, ObjectMatchers: models.ObjectMatchers{{"team", "=", "tsm"}},
				Routes: []*models.Route{
					{Receiver: "TSM Panic", ObjectMatchers: models.ObjectMatchers{{"severity", "=", "panic"}}, RepeatInterval: "10m"},
					{Receiver: "TSM Watch", ObjectMatchers: models.ObjectMatchers{{"severity", "=", "watch"}}},
				},
			}},
		},
		{
			name: "inherited parent receiver", team: "tsm",
			legacy: []*models.Route{{
				ObjectMatchers: models.ObjectMatchers{{"team", "=", "tsm"}},
				Routes: []*models.Route{
					{Receiver: "TSM Panic", ObjectMatchers: models.ObjectMatchers{{"severity", "=", "panic"}}, RepeatInterval: "10m"},
				},
			}},
		},
		{
			name: "personoversikt environments", team: "personoversikt",
			legacy: []*models.Route{
				{
					Receiver: "Slack personoversikt prod", Continue: true,
					ObjectMatchers: models.ObjectMatchers{{"team", "=", "personoversikt"}, {"env", "=~", "prod.*"}},
					GroupBy:        []string{"team", "env"}, GroupWait: "1m",
				},
				{
					Receiver: "Slack personoversikt dev", Continue: true,
					ObjectMatchers:    models.ObjectMatchers{{"team", "=", "personoversikt"}, {"env", "=~", "dev.*"}},
					MuteTimeIntervals: []string{"Kveld+natt"}, ActiveTimeIntervals: []string{"daytime"},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provisioning := NewMockProvisioningClientService(t)
			expectDiscardMuteTiming(provisioning)
			original := []*models.Route{
				{Receiver: "legacy contacts", Continue: true, ObjectMatchers: models.ObjectMatchers{{"__contacts__", "=~", ".*"}}},
				{ObjectMatchers: models.ObjectMatchers{{"app", "!=", ""}}},
			}
			original = slices.Insert(original, 1, tt.legacy...)
			before, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			tree := &models.Route{Receiver: "default", Provenance: models.Provenance("api"), Routes: original}
			provisioning.EXPECT().GetPolicyTree().RunAndReturn(func(...grafanaprovisioning.ClientOption) (*grafanaprovisioning.GetPolicyTreeOK, error) {
				snapshot := *tree
				snapshot.Routes = slices.Clone(tree.Routes)
				return &grafanaprovisioning.GetPolicyTreeOK{Payload: &snapshot}, nil
			}).Times(3)
			provisioning.EXPECT().PutPolicyTree(mock.Anything).RunAndReturn(func(params *grafanaprovisioning.PutPolicyTreeParams, _ ...grafanaprovisioning.ClientOption) (*grafanaprovisioning.PutPolicyTreeAccepted, error) {
				if params.XDisableProvenance != nil {
					t.Fatal("coexistence must preserve provisioning")
				}
				tree = params.Body
				return &grafanaprovisioning.PutPolicyTreeAccepted{}, nil
			}).Once()
			name := buildContactPointName(tt.team, "dev-gcp")
			provisioning.EXPECT().GetContactpoints(mock.Anything).Return(&grafanaprovisioning.GetContactpointsOK{}, nil).Once()
			provisioning.EXPECT().GetContactpoints(mock.Anything).Return(&grafanaprovisioning.GetContactpointsOK{
				Payload: []*models.EmbeddedContactPoint{{Name: name, UID: contactPointUID(name), Type: new(contactPointType)}},
			}, nil).Once()
			provisioning.EXPECT().PostContactpoints(mock.MatchedBy(func(params *grafanaprovisioning.PostContactpointsParams) bool {
				return params.Body.Name == name
			})).Return(&grafanaprovisioning.PostContactpointsAccepted{}, nil).Once()
			provisioning.EXPECT().PutContactpoint(mock.MatchedBy(func(params *grafanaprovisioning.PutContactpointParams) bool {
				return params.Body.Name == name && params.UID == contactPointUID(name)
			})).Return(&grafanaprovisioning.PutContactpointAccepted{}, nil).Once()
			reconciler := New(nil, nil, nil, nil, nil, nil, nil, provisioning, config.FeatureFlags{}, "webhook").(*grafanaReconciler)
			reconciler.templatesInitialized = true
			log, hook := test.NewNullLogger()
			for range 2 {
				err := reconciler.syncAlertingSnapshot(context.Background(), map[string][]*protoapi.TeamEnvironment{tt.team: {{
					EnvironmentName: "dev-gcp", SlackAlertsChannel: "#alerts",
				}}}, acceptDeletedTeam, log)
				if err != nil {
					t.Fatal(err)
				}
				if len(tree.Routes) != len(original)+1 {
					t.Fatalf("new team parent must be added exactly once: %+v", tree.Routes)
				}
				after, err := json.Marshal(tree.Routes[:len(original)])
				if err != nil || string(before) != string(after) {
					t.Fatal("legacy policies, app gate or their order changed")
				}
				parent := tree.Routes[len(original)]
				if !reconciledTeamNotificationRoute(parent, tt.team) || len(parent.Routes) != 2 || parent.Routes[0].Receiver != name {
					t.Fatalf("expected generated environment policy and fallback: %+v", parent)
				}
				entries := hook.AllEntries()
				if len(entries) != len(tt.legacy) {
					t.Fatalf("expected one warning per legacy policy on each reconciliation, got %d", len(entries))
				}
				for i, entry := range entries {
					if entry.Level != logrus.WarnLevel || entry.Data["team"] != tt.team ||
						entry.Data["receiver"] != tt.legacy[i].Receiver || entry.Data["continue"] != tt.legacy[i].Continue ||
						entry.Data["policy_index"] != i+1 || !strings.Contains(entry.Message, "remove it after verifying") {
						t.Fatalf("missing actionable legacy policy warning: %+v", entry)
					}
				}
				hook.Reset()
			}
		})
	}
}

func TestDiscardMuteTiming(t *testing.T) {
	ctx := context.Background()
	t.Run("accepts equivalent empty restrictions and timezone", func(t *testing.T) {
		provisioning := NewMockProvisioningClientService(t)
		provisioning.EXPECT().GetMuteTimingsWithParams(mock.Anything).Return(&grafanaprovisioning.GetMuteTimingsOK{
			Payload: models.MuteTimings{{
				Name: discardMuteTiming,
				TimeIntervals: []*models.TimeIntervalItem{{
					Times:       []*models.TimeIntervalTimeRange{{StartTime: "00:00", EndTime: "24:00"}},
					DaysOfMonth: []string{}, Months: []string{}, Weekdays: []string{}, Years: []string{},
					Location: "Europe/Oslo",
				}},
			}},
		}, nil).Once()
		if err := (&grafanaReconciler{provisioning: provisioning}).ensureDiscardMuteTiming(ctx); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("creates an all-day interval before the policy can reference it", func(t *testing.T) {
		provisioning := NewMockProvisioningClientService(t)
		provisioning.EXPECT().GetMuteTimingsWithParams(mock.Anything).Return(&grafanaprovisioning.GetMuteTimingsOK{}, nil).Once()
		provisioning.EXPECT().PostMuteTiming(mock.MatchedBy(func(params *grafanaprovisioning.PostMuteTimingParams) bool {
			return params.Context == ctx && params.XDisableProvenance == nil &&
				params.Body.Name == discardMuteTiming && len(params.Body.TimeIntervals) == 1 &&
				reflect.DeepEqual(params.Body.TimeIntervals[0], &models.TimeIntervalItem{
					Times: []*models.TimeIntervalTimeRange{{StartTime: "00:00", EndTime: "24:00"}},
				})
		})).Return(&grafanaprovisioning.PostMuteTimingCreated{}, nil).Once()
		if err := (&grafanaReconciler{provisioning: provisioning}).ensureDiscardMuteTiming(ctx); err != nil {
			t.Fatal(err)
		}
	})
	for _, tt := range []struct {
		name string
		resp *grafanaprovisioning.GetMuteTimingsOK
		err  error
	}{
		{"read fails", nil, errors.New("forbidden")},
		{"empty response", nil, nil},
		{"null interval", &grafanaprovisioning.GetMuteTimingsOK{Payload: models.MuteTimings{nil}}, nil},
		{"changed interval", &grafanaprovisioning.GetMuteTimingsOK{Payload: models.MuteTimings{{Name: discardMuteTiming}}}, nil},
		{"restricted days", &grafanaprovisioning.GetMuteTimingsOK{Payload: models.MuteTimings{{
			Name: discardMuteTiming, TimeIntervals: []*models.TimeIntervalItem{{
				Times:    []*models.TimeIntervalTimeRange{{StartTime: "00:00", EndTime: "24:00"}},
				Weekdays: []string{"monday:friday"},
			}},
		}}}, nil},
		{"partial day", &grafanaprovisioning.GetMuteTimingsOK{Payload: models.MuteTimings{{
			Name: discardMuteTiming, TimeIntervals: []*models.TimeIntervalItem{{
				Times: []*models.TimeIntervalTimeRange{{StartTime: "00:00", EndTime: "23:59"}},
			}},
		}}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provisioning := NewMockProvisioningClientService(t)
			provisioning.EXPECT().GetMuteTimingsWithParams(mock.Anything).Return(tt.resp, tt.err).Once()
			if err := (&grafanaReconciler{provisioning: provisioning}).ensureDiscardMuteTiming(ctx); err == nil {
				t.Fatal("expected an explicit error without creating or updating the interval")
			}
		})
	}
}

func TestNotificationRoutesToAdd(t *testing.T) {
	log, _ := test.NewNullLogger()
	reconciler := &grafanaReconciler{}
	desired := reconciler.buildNotificationRoutes("idm", []*protoapi.TeamEnvironment{
		{EnvironmentName: "dev-gcp", SlackAlertsChannel: "#team-idm"},
		{EnvironmentName: "prod-gcp", SlackAlertsChannel: "#team-idm"},
	}, log)
	manual := &models.Route{
		Receiver:       "team-idm-alerts-test",
		ObjectMatchers: models.ObjectMatchers{{"team", "=", "idm"}, {"env", "=~", "dev.*"}},
		Routes: []*models.Route{{
			Receiver:          "team-idm-alerts-test",
			ObjectMatchers:    models.ObjectMatchers{{"type", "=", "batch"}},
			MuteTimeIntervals: []string{"Kveld+natt"},
		}},
	}
	other := &models.Route{Receiver: "team-tsm", ObjectMatchers: models.ObjectMatchers{{"team", "=", "tsm"}}}

	t.Run("preserves unrelated routes and adds only missing routes", func(t *testing.T) {
		existing := []*models.Route{other, desired[0]}
		additions, err := routesToAdd(existing, desired, "idm")
		if err != nil || len(additions) != 1 || additions[0] != desired[1] {
			t.Fatalf("additions = %v, err = %v", additions, err)
		}
		if len(existing) != 2 || existing[0] != other || existing[1] != desired[0] {
			t.Fatal("existing routes were modified")
		}
	})

	t.Run("exact existing routes need no write", func(t *testing.T) {
		additions, err := routesToAdd(desired, desired, "idm")
		if err != nil || len(additions) != 0 {
			t.Fatalf("additions = %v, err = %v", additions, err)
		}
	})

	t.Run("preserves legacy regex team route", func(t *testing.T) {
		legacy := &models.Route{
			Receiver: "custom", ObjectMatchers: models.ObjectMatchers{{"team", "=~", "id.*"}},
		}
		additions, err := routesToAdd([]*models.Route{legacy}, desired, "idm")
		if err != nil || !reflect.DeepEqual(additions, desired) {
			t.Fatalf("expected new routes alongside legacy regex policy, got %v, %v", additions, err)
		}
	})

	tests := []struct {
		name     string
		existing []*models.Route
		desired  []*models.Route
	}{
		{"manual team route with children", []*models.Route{other, manual}, desired},
		{"unconfigured team environment", []*models.Route{desired[0]}, desired[1:]},
		{"changed route settings", []*models.Route{{
			Receiver:       desired[0].Receiver,
			ObjectMatchers: desired[0].ObjectMatchers,
			GroupWait:      "1m",
		}}, desired},
		{"receiver reused by another route", []*models.Route{{
			Receiver:       desired[0].Receiver,
			ObjectMatchers: models.ObjectMatchers{{"team", "=", "other"}},
		}}, desired},
		{"duplicate route", []*models.Route{desired[0], desired[0]}, desired},
		{"nested route for team", []*models.Route{{Routes: []*models.Route{manual}}}, desired},
		{"nested route reuses contact point", []*models.Route{{Routes: []*models.Route{{
			Receiver: desired[0].Receiver,
		}}}}, desired},
		{"legacy match route", []*models.Route{{Match: map[string]string{"team": "idm"}}}, desired},
		{"nil route", []*models.Route{nil}, desired},
		{"duplicate desired environments", nil, []*models.Route{desired[0], desired[0]}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := routesToAdd(tt.existing, tt.desired, "idm"); err == nil {
				t.Fatal("expected a conflict")
			}
		})
	}
	if len(manual.Routes) != 1 || len(manual.Routes[0].MuteTimeIntervals) != 1 {
		t.Fatal("manual route was modified")
	}
}

func TestStructuredTeamMatcherTypes(t *testing.T) {
	tests := []struct {
		name      string
		matchType models.MatchType
		value     string
		want      bool
		wantError bool
	}{
		{"equal", 0, "nais", true, false},
		{"equal mismatch", 0, "other", false, false},
		{"not equal", 1, "other", true, false},
		{"not equal mismatch", 1, "nais", false, false},
		{"regex", 2, "nais|other", true, false},
		{"regex mismatch", 2, "nai", false, false},
		{"not regex", 3, "other", true, false},
		{"not regex mismatch", 3, "nais|other", false, false},
		{"invalid type", 4, "nais", false, true},
		{"invalid regex", 2, "[", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			route := &models.Route{Matchers: models.Matchers{{Name: "team", Type: tt.matchType, Value: tt.value}}}
			got, err := routeMatchesTeam(route, "nais")
			if (err != nil) != tt.wantError || got != tt.want {
				t.Fatalf("routeMatchesTeam() = %v, %v; want %v, error %v", got, err, tt.want, tt.wantError)
			}
		})
	}
}

func TestTeamRegexMatching(t *testing.T) {
	matcher := func(pattern string, isEqual bool) *models.Matcher {
		matchType := matchRegexp
		if !isEqual {
			matchType = matchNotRegexp
		}
		return &models.Matcher{Name: "team", Value: pattern, Type: matchType}
	}

	tests := []struct {
		name     string
		route    *models.Route
		teamSlug string
		want     bool
	}{
		{"legacy substring", &models.Route{MatchRe: map[string]string{"team": "idm"}}, "idm-dev", false},
		{"legacy full match", &models.Route{MatchRe: map[string]string{"team": "idm-dev"}}, "idm-dev", true},
		{"legacy alternation anchored as a group", &models.Route{MatchRe: map[string]string{"team": "idm|idm-dev"}}, "idm-dev-extra", false},
		{"object substring", &models.Route{ObjectMatchers: models.ObjectMatchers{{"team", "=~", "idm"}}}, "idm-dev", false},
		{"object negated substring", &models.Route{ObjectMatchers: models.ObjectMatchers{{"team", "!~", "idm"}}}, "idm-dev", true},
		{"object negated full match", &models.Route{ObjectMatchers: models.ObjectMatchers{{"team", "!~", "idm-dev"}}}, "idm-dev", false},
		{"matcher substring", &models.Route{Matchers: models.Matchers{matcher("idm", true)}}, "idm-dev", false},
		{"matcher negated substring", &models.Route{Matchers: models.Matchers{matcher("idm", false)}}, "idm-dev", true},
		{"matcher negated full match", &models.Route{Matchers: models.Matchers{matcher("idm-dev", false)}}, "idm-dev", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := routeMatchesTeam(tt.route, tt.teamSlug)
			if err != nil || got != tt.want {
				t.Fatalf("routeMatchesTeam() = %v, %v; want %v", got, err, tt.want)
			}
		})
	}

	for _, route := range []*models.Route{
		{MatchRe: map[string]string{"team": "["}},
		{ObjectMatchers: models.ObjectMatchers{{"team", "=~", "["}}},
		{Matchers: models.Matchers{matcher("[", true)}},
	} {
		if _, err := routeMatchesTeam(route, "idm"); err == nil {
			t.Fatal("expected invalid team regex to fail")
		}
	}
}

func TestAllTeamMatchersMustMatch(t *testing.T) {
	matcher := func(value string, isRegex, isEqual bool) *models.Matcher {
		matchType := matchEqual
		if isRegex {
			matchType = matchRegexp
		}
		if !isEqual {
			matchType++
		}
		return &models.Matcher{Name: "team", Value: value, Type: matchType}
	}

	tests := []struct {
		name  string
		route *models.Route
		team  string
		want  bool
	}{
		{"matching object predicates", &models.Route{
			ObjectMatchers: models.ObjectMatchers{{"team", "=~", "aura|nais"}, {"team", "!=", "nais"}},
		}, "aura", true},
		{"object exclusion after matching regex", &models.Route{
			ObjectMatchers: models.ObjectMatchers{{"team", "=~", "aura|nais"}, {"team", "!=", "nais"}},
		}, "nais", false},
		{"object exclusion before matching regex", &models.Route{
			ObjectMatchers: models.ObjectMatchers{{"team", "!=", "nais"}, {"team", "=~", "aura|nais"}},
		}, "nais", false},
		{"matching structured predicates", &models.Route{
			Matchers: models.Matchers{matcher("aura|nais", true, true), matcher("nais", false, false)},
		}, "aura", true},
		{"structured exclusion", &models.Route{
			Matchers: models.Matchers{matcher("aura|nais", true, true), matcher("nais", false, false)},
		}, "nais", false},
		{"legacy match and regex agree", &models.Route{
			Match: map[string]string{"team": "nais"}, MatchRe: map[string]string{"team": "aura|nais"},
		}, "nais", true},
		{"legacy match excludes despite matching regex", &models.Route{
			Match: map[string]string{"team": "aura"}, MatchRe: map[string]string{"team": "aura|nais"},
		}, "nais", false},
		{"mixed formats exclude", &models.Route{
			Match: map[string]string{"team": "nais"}, ObjectMatchers: models.ObjectMatchers{{"team", "!=", "nais"}},
		}, "nais", false},
		{"other labels remain conservative", &models.Route{
			ObjectMatchers: models.ObjectMatchers{{"team", "=", "nais"}, {"env", "=", "dev-gcp"}},
		}, "nais", true},
		{"no team matcher", &models.Route{
			ObjectMatchers: models.ObjectMatchers{{"env", "=", "dev-gcp"}},
		}, "nais", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := routeMatchesTeam(tt.route, tt.team)
			if err != nil || got != tt.want {
				t.Fatalf("routeMatchesTeam() = %v, %v; want %v", got, err, tt.want)
			}
		})
	}

	route := &models.Route{
		ObjectMatchers: models.ObjectMatchers{{"team", "!=", "nais"}, {"team", "=~", "["}},
	}
	if _, err := routeMatchesTeam(route, "nais"); err == nil {
		t.Fatal("invalid matcher must fail even when another matcher excludes the team")
	}
}

func TestNotificationRoutesToAddWithRegex(t *testing.T) {
	log, _ := test.NewNullLogger()
	desired := (&grafanaReconciler{}).buildNotificationRoutes("idm-dev", []*protoapi.TeamEnvironment{{
		EnvironmentName: "prod-gcp", SlackAlertsChannel: "#idm",
	}}, log)

	additions, err := routesToAdd([]*models.Route{{
		Receiver: "manual", ObjectMatchers: models.ObjectMatchers{{"team", "=~", "idm"}},
	}}, desired, "idm-dev")
	if err != nil || len(additions) != 1 || additions[0] != desired[0] {
		t.Fatalf("substring regex should not conflict: additions = %v, err = %v", additions, err)
	}

	additions, err = routesToAdd([]*models.Route{{
		Receiver: "manual", ObjectMatchers: models.ObjectMatchers{{"team", "!~", "idm"}},
	}}, desired, "idm-dev")
	if err != nil || len(additions) != 1 || additions[0] != desired[0] {
		t.Fatalf("legacy negated regex should allow new routes: additions = %v, err = %v", additions, err)
	}
}

func TestNotificationRoutesWithExcludedTeam(t *testing.T) {
	log, _ := test.NewNullLogger()
	manual := &models.Route{
		Receiver: "manual",
		ObjectMatchers: models.ObjectMatchers{
			{"team", "=~", "aura|nais"},
			{"team", "!=", "nais"},
		},
	}
	desired := (&grafanaReconciler{}).buildNotificationRoutes("nais", []*protoapi.TeamEnvironment{{
		EnvironmentName: "prod-gcp", SlackAlertsChannel: "#nais",
	}}, log)

	additions, err := routesToAdd([]*models.Route{manual}, desired, "nais")
	if err != nil || len(additions) != 1 || additions[0] != desired[0] {
		t.Fatalf("excluded team should not conflict: additions = %v, err = %v", additions, err)
	}
	auraRoutes := (&grafanaReconciler{}).buildNotificationRoutes("aura", []*protoapi.TeamEnvironment{{
		EnvironmentName: "prod-gcp", SlackAlertsChannel: "#aura",
	}}, log)
	if additions, err := routesToAdd([]*models.Route{manual}, auraRoutes, "aura"); err != nil || !reflect.DeepEqual(additions, auraRoutes) {
		t.Fatalf("applicable legacy route should allow new routes: additions = %v, err = %v", additions, err)
	}

	for _, tt := range []struct {
		team    string
		blocked bool
	}{
		{"nais", false},
		{"aura", true},
	} {
		t.Run(tt.team, func(t *testing.T) {
			_, err := removeTeamNotificationRoutes(&models.Route{Routes: []*models.Route{manual}}, tt.team, make(map[string]bool))
			if (err != nil) != tt.blocked {
				t.Fatalf("removeTeamNotificationRoutes() error = %v, want blocked = %v", err, tt.blocked)
			}
		})
	}
}

func TestNotificationRoutesOnDelete(t *testing.T) {
	ctx := context.Background()
	log, _ := test.NewNullLogger()
	team := &protoapi.Team{Slug: "idm"}

	t.Run("missing clients fail closed even when alerting is disabled", func(t *testing.T) {
		provisioning := NewMockProvisioningClientService(t)
		teams := NewMockTeamsClientService(t)
		reconciler := New(nil, teams, nil, nil, nil, nil, nil, provisioning, config.FeatureFlags{}, "webhook")
		if err := reconciler.(*grafanaReconciler).deleteTeam(ctx, team.Slug, log); err == nil {
			t.Fatal("expected missing folders client to block deletion")
		}
	})

	t.Run("manual team route blocks deletion", func(t *testing.T) {
		tree := &models.Route{Provenance: models.Provenance("api"), Routes: []*models.Route{{
			Receiver: "manual", ObjectMatchers: models.ObjectMatchers{{"team", "=", "idm"}},
		}}}
		_, err := removeTeamNotificationRoutes(tree, team.Slug, make(map[string]bool))
		if err == nil || len(tree.Routes) != 1 {
			t.Fatalf("expected manual route to block deletion without mutating baseline, got %v", err)
		}
	})

	t.Run("nested team route blocks deletion", func(t *testing.T) {
		tree := &models.Route{Routes: []*models.Route{{Routes: []*models.Route{{
			ObjectMatchers: models.ObjectMatchers{{"team", "=", "idm"}},
		}}}}}
		_, err := removeTeamNotificationRoutes(tree, team.Slug, make(map[string]bool))
		if err == nil || len(tree.Routes[0].Routes) != 1 {
			t.Fatalf("expected nested route to block deletion, got %v", err)
		}
	})

	t.Run("regex routes use full team matches", func(t *testing.T) {
		for _, tt := range []struct {
			name    string
			op      string
			blocked bool
		}{
			{"substring regex", "=~", false},
			{"negated substring regex", "!~", true},
		} {
			t.Run(tt.name, func(t *testing.T) {
				tree := &models.Route{Routes: []*models.Route{{
					Receiver: "manual", ObjectMatchers: models.ObjectMatchers{{"team", tt.op, "idm"}},
				}}}
				_, err := removeTeamNotificationRoutes(tree, "idm-dev", make(map[string]bool))
				if (err != nil) != tt.blocked {
					t.Fatalf("removeTeamNotificationRoutes() error = %v, want blocked = %v", err, tt.blocked)
				}
			})
		}
	})
}
