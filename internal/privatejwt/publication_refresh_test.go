package privatejwt

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/protobuf/types/known/durationpb"
)

func pendingPKJWTController(t *testing.T, g Gateway) (*Controller, *atomic.Int64) {
	t.Helper()
	c, err := NewControllerWithGateway(g, &fakeControllerReader{values: []string{"fixture-key"}}, "vault", nil, nil, tokenregistry.New())
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int64)
	c.retryJitter = func(d time.Duration) time.Duration { return d + d/2 }
	c.minterFactory = func(Contract) (Minter, error) {
		return refreshMinterFunc(func(context.Context, string) (Token, error) {
			n := calls.Add(1)
			return Token{AccessToken: fmt.Sprintf("fixture-token-%d", n), ExpiresAt: time.Now().Add(45 * time.Second)}, nil
		}), nil
	}
	return c, calls
}

func TestSchedulerPKJWTRefreshDeadlineWithPendingPublication(t *testing.T) {
	for _, outcome := range []string{"no_delivery_receipt", "gateway_failure", "normal_delivery"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &fakeControllerGateway{profile: testProfile(), providers: []*model.Provider{testProvider("0", "provider-0")}}
				g.profile.Credentials[0].Refresh.RefreshBefore = durationpb.New(15 * time.Second)
				g.noDeliveryAlways = outcome == "no_delivery_receipt"
				if outcome == "gateway_failure" {
					g.failPublishes = 1000
				}
				c, calls := pendingPKJWTController(t, g)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { c.Run(ctx); close(done) }()
				defer func() { cancel(); <-done }()
				synctest.Wait()
				if calls.Load() != 1 {
					t.Fatalf("initial mint count=%d", calls.Load())
				}
				// 1.5s, 4.5s, 10.5s, 22.5s: all retries before refreshAt
				// retain the minted generation. The next 24s backoff must not
				// hide refreshAt=30s behind hard expiry=45s.
				for _, step := range []time.Duration{1500 * time.Millisecond, 3 * time.Second, 6 * time.Second, 12 * time.Second} {
					time.Sleep(step)
					synctest.Wait()
					if calls.Load() != 1 {
						t.Fatal("an earlier publication retry needlessly reminted")
					}
				}
				if got := c.nextWorkDelay(time.Now().Add(time.Minute), ""); got != 7500*time.Millisecond {
					t.Fatalf("publication retry postponed refreshAt: next=%s want=7.5s (TTL=45s, lead=15s)", got)
				}
				time.Sleep(7500*time.Millisecond - time.Nanosecond)
				synctest.Wait()
				if calls.Load() != 1 {
					t.Fatal("refreshed before the inclusive lead boundary")
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if calls.Load() != 2 {
					t.Fatalf("refreshAt reached but pending publication retained the old token: mints=%d want=2", calls.Load())
				}
				value, matched, err := c.tokens.Lookup(t.Context(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "0", Provider: "provider-0", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token")
				if err != nil || !matched || value.Token != "fixture-token-2" || !value.ExpiresAt.Equal(time.Now().Add(45*time.Second)) {
					t.Fatalf("refreshed generation unavailable: matched=%v err=%v", matched, err)
				}
				g.mu.Lock()
				attempts, lists := len(g.events), g.listCalls
				g.mu.Unlock()
				wantAttempts := 6
				if outcome == "normal_delivery" {
					wantAttempts = 2
				}
				if attempts != wantAttempts || lists != 1 {
					t.Fatalf("unexpected publication/discovery: attempts=%d want=%d lists=%d", attempts, wantAttempts, lists)
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				g.mu.Lock()
				after := len(g.events)
				g.mu.Unlock()
				if calls.Load() != 2 || after != attempts {
					t.Fatal("past refresh deadline caused a publication busy loop")
				}
			})
		})
	}
}

type slowPendingPublication struct {
	*fakeControllerGateway
	first atomic.Bool
}

func (g *slowPendingPublication) PublishGeneration(ctx context.Context, target gateway.Target, expiry time.Time) error {
	if g.first.CompareAndSwap(true, false) {
		time.Sleep(30*time.Second + 500*time.Millisecond)
	}
	return g.fakeControllerGateway.PublishGeneration(ctx, target, expiry)
}

func TestSchedulerPKJWTRefreshAfterPublicationCrossesDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := &fakeControllerGateway{profile: testProfile(), providers: []*model.Provider{testProvider("0", "provider-0")}, noDeliveryAlways: true}
		base.profile.Credentials[0].Refresh.RefreshBefore = durationpb.New(15 * time.Second)
		g := &slowPendingPublication{fakeControllerGateway: base}
		g.first.Store(true)
		c, calls := pendingPKJWTController(t, g)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		time.Sleep(30*time.Second + 500*time.Millisecond)
		synctest.Wait()
		if calls.Load() == 1 {
			if got := c.nextWorkDelay(time.Now().Add(time.Minute), ""); got != time.Millisecond {
				t.Fatalf("publication returned after refreshAt but added backoff: next=%s want=1ms", got)
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
		}
		if calls.Load() != 2 {
			t.Fatalf("overdue token not refreshed on the next scan: mints=%d", calls.Load())
		}
	})
}

func TestPKJWTPendingRefreshFailureBacksOffWithoutExtendingExpiry(t *testing.T) {
	f := retryFixture(t, 45*time.Second, 15*time.Second, 1)
	f.c.retryJitter = func(d time.Duration) time.Duration { return d + d/2 }
	f.g.noDeliveryAlways = true
	f.c.stateMu.Lock()
	f.c.instances[retryKey("0")].pendingPublish = true
	f.c.stateMu.Unlock()
	f.reconcile()
	originalExpiry := f.state().expiresAt
	f.fail.Store(true)
	f.advance(30 * time.Second)
	f.reconcile()
	if f.calls.Load() != 2 || !f.state().retryAt.Equal(f.c.now().Add(1500*time.Millisecond)) || f.state().retryPublication {
		t.Fatal("due refresh did not attempt exchange and establish a future refresh-failure backoff")
	}
	f.reconcile()
	if f.calls.Load() != 2 || !f.state().expiresAt.Equal(originalExpiry) {
		t.Fatal("past refreshAt caused a retry loop or extended the old token expiry")
	}
	owner := tokenregistry.Owner{Workspace: "team-a", ProviderID: "0", Provider: "provider-0", CredentialKey: "ACCESS_TOKEN"}
	ref := "hcv:secret/data/tokens#access_token"
	if value, matched, err := f.c.tokens.Lookup(t.Context(), owner, ref); err != nil || !matched || value.Token == "" || !value.ExpiresAt.Equal(originalExpiry) {
		t.Fatal("refresh failure dropped the still-valid original generation")
	}
	f.advance(15 * time.Second)
	f.reconcile()
	if !f.state().retryAt.After(f.c.now()) || !f.state().expiresAt.Equal(originalExpiry) {
		t.Fatal("hard expiry must retain a future backoff without extending the token")
	}
	if value, matched, err := f.c.tokens.Lookup(t.Context(), owner, ref); !matched || err == nil || value.Token != "" {
		t.Fatal("failed refresh returned an expired token")
	}
}
