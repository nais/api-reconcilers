package grafana_reconciler

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"

	grafanaprovisioning "github.com/grafana/grafana-openapi-client-go/client/provisioning"
	"github.com/grafana/grafana-openapi-client-go/models"
	"github.com/nais/api-reconcilers/internal/cmd/reconciler/config"
	"github.com/nais/api/pkg/apiclient"
	"github.com/nais/api/pkg/apiclient/protoapi"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/mock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func acceptDeletedTeam(string) error { return nil }

func acceptTeamRoutes([]*models.Route) error { return nil }

func TestAlertingTreePreservesCurrentRouting(t *testing.T) {
	log, _ := test.NewNullLogger()
	r := &grafanaReconciler{}
	prod := buildEnvironmentNotificationRoute("idm", "prod")
	dev := buildEnvironmentNotificationRoute("idm", "dev")
	managed, err := planTeamNotificationRoutes(nil, []*models.Route{prod, dev}, "idm")
	if err != nil {
		t.Fatal(err)
	}
	legacy := &models.Route{Receiver: "legacy", Continue: true, ObjectMatchers: models.ObjectMatchers{{"team", "=", "idm"}}}
	other := buildEnvironmentNotificationRoute("another", "dev")
	departed := buildEnvironmentNotificationRoute("departed", "dev")
	tree := &models.Route{Receiver: "default", Routes: []*models.Route{legacy, managed[0], other, departed}}
	future := r.buildNotificationRoutes("future", []*protoapi.TeamEnvironment{{EnvironmentName: "prod", SlackAlertsChannel: "#future"}}, log)
	desired := map[string][]*models.Route{"idm": {prod}, "another": {other}, "future": future}

	planned, rejected := planAlertingTree(tree, desired, acceptTeamRoutes)
	if len(rejected) != 0 {
		t.Fatal(rejected)
	}
	if planned.Routes[0] != legacy || planned.Routes[2] != other || generatedRouteTeam(planned.Routes[3]) != "future" || len(planned.Routes) != 4 {
		t.Fatalf("unexpected routes %#v", planned.Routes)
	}
	if got := planned.Routes[1].Routes; len(got) != 2 || got[0].Receiver != prod.Receiver || !usesDiscardTiming(got[1]) {
		t.Fatalf("expected only production and the existing fallback, got %#v", got)
	}
	if len(tree.Routes[1].Routes) != 3 {
		t.Fatal("planner modified the baseline")
	}
	again, rejected := planAlertingTree(planned, desired, acceptTeamRoutes)
	if len(rejected) != 0 || !reflect.DeepEqual(again, planned) {
		t.Fatalf("second plan changed the tree: %v", rejected)
	}
}

func TestAlertingSnapshotPrunesOnlyUnreferencedContactPoints(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "successful policy update"
		if fail {
			name = "policy update failed"
		}
		t.Run(name, func(t *testing.T) {
			state, reconciler := newDeletionGrafana(t)
			log, _ := test.NewNullLogger()
			state.points = state.points[:6]
			if fail {
				state.failure = "PUT /api/v1/provisioning/policies"
			}
			err := reconciler.syncAlertingSnapshot(context.Background(), nil, acceptDeletedTeam, log)
			if fail {
				if err == nil || len(state.mutations) != 0 {
					t.Fatalf("failed write must prevent cleanup; mutations %v, error %v", state.mutations, err)
				}
				return
			}
			want := []string{
				"PUT /api/v1/provisioning/policies",
				"DELETE /api/v1/provisioning/contact-points/adopted-uid",
				"DELETE /api/v1/provisioning/contact-points/hyphenated-team",
				"DELETE /api/v1/provisioning/contact-points/old-environment",
			}
			if err != nil || !reflect.DeepEqual(state.mutations, want) {
				t.Fatalf("mutations %v, want %v; error %v", state.mutations, want, err)
			}
		})
	}
}

func TestAlertingRefusesIncompleteTeamSnapshot(t *testing.T) {
	client, server := apiclient.NewMockClient(t)
	log, _ := test.NewNullLogger()
	r := New(nil, nil, nil, nil, nil, nil, nil, NewMockProvisioningClientService(t), config.FeatureFlags{}, "").(*grafanaReconciler)
	server.Reconcilers.EXPECT().List(mock.Anything, mock.Anything).Return(&protoapi.ListReconcilersResponse{
		Nodes: []*protoapi.Reconciler{{Name: r.Name(), Enabled: true}},
	}, nil).Once()
	server.Teams.EXPECT().List(mock.Anything, mock.Anything).Return(&protoapi.ListTeamsResponse{
		Nodes: []*protoapi.Team{{Slug: "idm"}},
	}, nil).Once()
	server.Teams.EXPECT().Environments(mock.Anything, mock.Anything).Return(nil, errors.New("API unavailable")).Once()
	if err := r.syncAlerting(context.Background(), client, log); err == nil {
		t.Fatal("expected incomplete snapshot to fail")
	}
}

func TestAlertingVerifiesAbsentTeamBeforePruning(t *testing.T) {
	for _, resource := range []string{"policy", "contact point"} {
		t.Run(resource, func(t *testing.T) {
			for _, deleted := range []bool{false, true} {
				client, server := apiclient.NewMockClient(t)
				state, r := newDeletionGrafana(t)
				log, _ := test.NewNullLogger()
				state.tree.Routes = nil
				state.points = nil
				if resource == "policy" {
					state.tree.Routes = []*models.Route{buildEnvironmentNotificationRoute("idm", "prod")}
				} else {
					state.points = []*models.EmbeddedContactPoint{{Name: "team-idm-prod", UID: "adopted"}}
				}
				server.Reconcilers.EXPECT().List(mock.Anything, mock.Anything).Return(&protoapi.ListReconcilersResponse{
					Nodes: []*protoapi.Reconciler{{Name: r.Name(), Enabled: true}},
				}, nil).Once()
				server.Teams.EXPECT().List(mock.Anything, mock.Anything).
					Return(&protoapi.ListTeamsResponse{}, nil).Once()
				get := server.Teams.EXPECT().Get(mock.Anything, &protoapi.GetTeamRequest{Slug: "idm"})
				if deleted {
					get.Return(nil, status.Error(codes.NotFound, "not found")).Once()
				} else {
					get.Return(&protoapi.GetTeamResponse{Team: &protoapi.Team{Slug: "idm"}}, nil).Once()
				}
				err := r.syncAlerting(t.Context(), client, log)
				if deleted && (err != nil || len(state.mutations) != 1) {
					t.Fatalf("confirmed deletion: err = %v, mutations = %v", err, state.mutations)
				}
				if !deleted && (err == nil || len(state.mutations) != 0) {
					t.Fatalf("live team absent from listing: err = %v, mutations = %v", err, state.mutations)
				}
			}
		})
	}
}

func TestAlertingTeamFailureDoesNotBlockOtherTeams(t *testing.T) {
	for _, cause := range []string{"policy conflict", "contact point failure"} {
		t.Run(cause, func(t *testing.T) {
			provisioning := NewMockProvisioningClientService(t)
			r := New(nil, nil, nil, nil, nil, nil, nil, provisioning, config.FeatureFlags{}, "").(*grafanaReconciler)
			r.templatesInitialized = true
			log, _ := test.NewNullLogger()
			failedRoute := buildEnvironmentNotificationRoute("a", "prod")
			if cause == "policy conflict" {
				failedRoute.GroupWait = "2m"
			} else {
				provisioning.EXPECT().PostContactpoints(mock.MatchedBy(func(p *grafanaprovisioning.PostContactpointsParams) bool {
					return p.Body.Name == "team-a-prod"
				})).Return(nil, errors.New("Grafana rejected contact point")).Once()
			}
			tree := &models.Route{Receiver: "default", Routes: []*models.Route{failedRoute}}
			provisioning.EXPECT().GetPolicyTree().Return(&grafanaprovisioning.GetPolicyTreeOK{Payload: tree}, nil).Twice()
			provisioning.EXPECT().GetContactpoints(mock.Anything).Return(&grafanaprovisioning.GetContactpointsOK{
				Payload: []*models.EmbeddedContactPoint{{Name: "team-a-stale", UID: "protected"}},
			}, nil).Once()
			provisioning.EXPECT().PostContactpoints(mock.MatchedBy(func(p *grafanaprovisioning.PostContactpointsParams) bool {
				return p.Body.Name == "team-b-prod"
			})).Return(&grafanaprovisioning.PostContactpointsAccepted{}, nil).Once()
			expectDiscardMuteTiming(provisioning)
			provisioning.EXPECT().PutPolicyTree(mock.MatchedBy(func(p *grafanaprovisioning.PutPolicyTreeParams) bool {
				return len(p.Body.Routes) == 2 && p.Body.Routes[0] == failedRoute && generatedRouteTeam(p.Body.Routes[1]) == "b"
			})).Return(&grafanaprovisioning.PutPolicyTreeAccepted{}, nil).Once()
			err := r.syncAlertingSnapshot(t.Context(), map[string][]*protoapi.TeamEnvironment{
				"a": {{EnvironmentName: "prod", SlackAlertsChannel: "#a"}},
				"b": {{EnvironmentName: "prod", SlackAlertsChannel: "#b"}},
			}, acceptDeletedTeam, log)
			if err == nil {
				t.Fatal("expected the failed team to be reported")
			}
		})
	}
}

func TestAlertingRemovingLastFlatRouteLeavesDefaultRouting(t *testing.T) {
	tree := &models.Route{Receiver: "default", Routes: []*models.Route{buildEnvironmentNotificationRoute("idm", "prod")}}
	desired := map[string][]*models.Route{"idm": nil}
	for range 2 {
		planned, rejected := planAlertingTree(tree, desired, acceptTeamRoutes)
		if len(rejected) != 0 || planned.Receiver != "default" || len(planned.Routes) != 0 {
			t.Fatalf("default routing not preserved: %#v, %v", planned, rejected)
		}
		tree = planned
	}
}

func TestAlertingWorkerProcessesChangesDuringSync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		log, _ := test.NewNullLogger()
		r := New(nil, nil, nil, nil, nil, nil, nil, nil, config.FeatureFlags{EnableGrafanaAlerts: true}, "").(*grafanaReconciler)
		started := make(chan struct{})
		release := make(chan struct{})
		go r.runAlerting(ctx, func(context.Context) error {
			started <- struct{}{}
			<-release
			return nil
		}, log)
		<-started
		r.markAlertingDirty()
		r.markAlertingDirty()
		release <- struct{}{}
		<-started
		release <- struct{}{}
		synctest.Wait()
		select {
		case <-started:
			t.Fatal("duplicate wakeups were not coalesced")
		default:
		}
	})
}

func TestAlertingRetainsMatchingContactPoint(t *testing.T) {
	r := New(nil, nil, nil, nil, nil, nil, nil, NewMockProvisioningClientService(t), config.FeatureFlags{}, "webhook").(*grafanaReconciler)
	name := "team-idm-prod"
	point := &models.EmbeddedContactPoint{UID: "adopted", Name: name, Type: new(contactPointType), Settings: r.buildSlackContactPointSettings("#alerts")}
	if err := r.applyContactPoint(t.Context(), name, "#alerts", []*models.EmbeddedContactPoint{point}); err != nil {
		t.Fatal(err)
	}
}

func TestAlertingReconcilesRedactedWebhookOncePerVersion(t *testing.T) {
	provisioning := NewMockProvisioningClientService(t)
	r := New(nil, nil, nil, nil, nil, nil, nil, provisioning, config.FeatureFlags{}, "original").(*grafanaReconciler)
	name := "team-idm-prod"
	settings := r.buildSlackContactPointSettings("#alerts")
	settings["url"] = "[REDACTED]"
	points := []*models.EmbeddedContactPoint{{UID: "adopted", Name: name, Type: new(contactPointType), Settings: settings}}
	for _, version := range []string{"original", "rotated"} {
		r.slackWebhookURL = version
		provisioning.EXPECT().PutContactpoint(mock.MatchedBy(func(p *grafanaprovisioning.PutContactpointParams) bool {
			return p.UID == "adopted" && reflect.DeepEqual(p.Body.Settings, r.buildSlackContactPointSettings("#alerts"))
		})).Return(&grafanaprovisioning.PutContactpointAccepted{}, nil).Once()
		for range 2 {
			if err := r.applyContactPoint(t.Context(), name, "#alerts", points); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestAlertingMuteTimingFailurePreventsPolicyWrite(t *testing.T) {
	provisioning := NewMockProvisioningClientService(t)
	r := New(nil, nil, nil, nil, nil, nil, nil, provisioning, config.FeatureFlags{}, "").(*grafanaReconciler)
	log, _ := test.NewNullLogger()
	routes, err := planTeamNotificationRoutes(nil, nil, "idm")
	if err != nil {
		t.Fatal(err)
	}
	provisioning.EXPECT().GetPolicyTree().Return(&grafanaprovisioning.GetPolicyTreeOK{Payload: &models.Route{Receiver: "default", Routes: routes}}, nil).Once()
	provisioning.EXPECT().GetContactpoints(mock.Anything).Return(&grafanaprovisioning.GetContactpointsOK{}, nil).Once()
	provisioning.EXPECT().GetMuteTimingsWithParams(mock.Anything).Return(nil, errors.New("Grafana unavailable")).Once()
	if err := r.syncAlertingSnapshot(t.Context(), map[string][]*protoapi.TeamEnvironment{"idm": nil}, acceptDeletedTeam, log); err == nil {
		t.Fatal("expected a mute timing failure")
	}
}
