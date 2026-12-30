package active

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

type startupGateway struct {
	fakeGateway
	mu            sync.Mutex
	calls         []time.Time
	firstError    bool
	firstDuration time.Duration
}

func (g *startupGateway) ListWorkspaceProviders(context.Context, string, string) ([]*model.Provider, string, error) {
	g.mu.Lock()
	g.calls = append(g.calls, time.Now())
	first := len(g.calls) == 1
	g.mu.Unlock()
	if first {
		time.Sleep(g.firstDuration)
		if g.firstError {
			return nil, "", errors.New("temporary startup failure")
		}
	}
	return nil, "", nil
}

func (g *startupGateway) recorded() []time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]time.Time(nil), g.calls...)
}

func TestRunInitialDelayAndRegularPeriod(t *testing.T) {
	for _, tc := range []struct {
		name          string
		interval      time.Duration
		delay         time.Duration
		firstError    bool
		firstDuration time.Duration
	}{
		{name: "short", interval: time.Second, delay: time.Second},
		{name: "long", interval: time.Minute, delay: 5 * time.Second},
		{name: "cap-boundary", interval: 5 * time.Second, delay: 5 * time.Second},
		{name: "first-failure", interval: time.Minute, delay: 5 * time.Second, firstError: true},
		{name: "slow-first", interval: 10 * time.Second, delay: 5 * time.Second, firstDuration: 2 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &startupGateway{firstError: tc.firstError, firstDuration: tc.firstDuration}
				c := &Controller{Gateway: g, Workspaces: []string{"team-a"}, Interval: tc.interval}
				start := time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { c.Run(ctx); close(done) }()
				defer func() { cancel(); <-done }()
				synctest.Wait()
				time.Sleep(tc.delay - time.Nanosecond)
				synctest.Wait()
				if len(g.recorded()) != 0 {
					t.Fatal("first reconciliation ran before the startup delay")
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if calls := g.recorded(); len(calls) != 1 || !calls[0].Equal(start.Add(tc.delay)) {
					t.Fatal("first reconciliation missed the startup delay boundary")
				}
				time.Sleep(tc.firstDuration)
				synctest.Wait()
				for next := 2; next <= 3; next++ {
					time.Sleep(tc.interval - time.Nanosecond)
					synctest.Wait()
					if len(g.recorded()) != next-1 {
						t.Fatal("startup delay changed a subsequent reconciliation period")
					}
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					want := start.Add(tc.delay + tc.firstDuration + time.Duration(next-1)*tc.interval)
					if calls := g.recorded(); len(calls) != next || !calls[next-1].Equal(want) {
						t.Fatal("regular reconciliation did not retain its existing cadence")
					}
				}
			})
		})
	}
}

func TestRunStartupCancellation(t *testing.T) {
	for _, alreadyCancelled := range []bool{false, true} {
		t.Run(map[bool]string{false: "during-wait", true: "already-cancelled"}[alreadyCancelled], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &startupGateway{}
				c := &Controller{Gateway: g, Workspaces: []string{"team-a"}, Interval: time.Minute}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if alreadyCancelled {
					cancel()
				}
				done := make(chan struct{})
				go func() { c.Run(ctx); close(done) }()
				synctest.Wait()
				if !alreadyCancelled {
					time.Sleep(4 * time.Second)
					cancel()
					synctest.Wait()
				}
				select {
				case <-done:
				default:
					t.Fatal("startup cancellation did not stop Run promptly")
				}
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if len(g.recorded()) != 0 {
					t.Fatal("cancelled startup performed a reconciliation")
				}
			})
		})
	}
}

func TestRunDisabledDoesNotReconcile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &startupGateway{}
		c := &Controller{Gateway: g, Workspaces: []string{"team-a"}}
		done := make(chan struct{})
		go func() { c.Run(t.Context()); close(done) }()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("disabled Run did not return immediately")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(g.recorded()) != 0 {
			t.Fatal("zero interval must disable background reconciliation")
		}
	})
}

func TestRunStartupAllowsImmediateObservations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &startupGateway{}
		c := &Controller{Gateway: g, Workspaces: []string{"team-a"}, Interval: time.Minute}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		owner := storage.Owner{Workspace: "team-a", ProviderID: "p1", Provider: "provider", CredentialKey: "TOKEN"}
		observation := driver.ResolvedHCV{HCVObservation: driver.HCVObservation{
			Key: storage.Key{ObjectType: storage.TypeReference, ID: "h1"}, Owner: owner, ResourceVersion: 1,
		}}
		c.ObserveHCV([]driver.ResolvedHCV{observation})
		time.Sleep(3 * time.Second)
		synctest.Wait()
		observation.ResourceVersion++
		c.ObserveHCV([]driver.ResolvedHCV{observation})
		c.mu.Lock()
		observed := c.hints[owner]
		accepted := observed != nil && observed.observation.ResourceVersion == 2 && c.observationSeq == 2
		c.mu.Unlock()
		if !accepted || len(g.recorded()) != 0 {
			t.Fatal("startup wait must accept observations without reconciling yet")
		}
	})
}
