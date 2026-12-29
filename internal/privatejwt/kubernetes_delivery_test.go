package privatejwt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	api "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

// The Gateway fixture resolves the original handle on each update. An old
// observation is deliberately reported before the correct one on first login.
type deliveryGateway struct {
	api.UnimplementedOpenShellServer
	mu         sync.Mutex
	profile    *api.ProviderProfile
	profileErr error
	provider   *model.Provider
	driver     *driver.Driver
	query      *pb.ResolveCredentialsRequest
	receipt    *api.ProviderMutationReceipt
	installed  []string
	checks     int
}

func (g *deliveryGateway) ListProviders(context.Context, *api.ListProvidersRequest) (*api.ListProvidersResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return &api.ListProvidersResponse{Providers: []*model.Provider{proto.Clone(g.provider).(*model.Provider)}}, nil
}
func (g *deliveryGateway) ListProviderProfiles(context.Context, *api.ListProviderProfilesRequest) (*api.ListProviderProfilesResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if status.Code(g.profileErr) == codes.NotFound {
		return &api.ListProviderProfilesResponse{}, nil
	}
	if g.profileErr != nil {
		return nil, g.profileErr
	}
	return &api.ListProviderProfilesResponse{Profiles: []*api.ProviderProfile{proto.Clone(g.profile).(*api.ProviderProfile)}}, nil
}

func (g *deliveryGateway) GetProviderProfile(context.Context, *api.GetProviderProfileRequest) (*api.ProviderProfileResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.profileErr != nil {
		return nil, g.profileErr
	}
	return &api.ProviderProfileResponse{Profile: proto.Clone(g.profile).(*api.ProviderProfile)}, nil
}
func (g *deliveryGateway) GetProvider(context.Context, *api.GetProviderRequest) (*api.ProviderResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return &api.ProviderResponse{Provider: proto.Clone(g.provider).(*model.Provider)}, nil
}
func (*deliveryGateway) GetProviderRefreshStatus(context.Context, *api.GetProviderRefreshStatusRequest) (*api.GetProviderRefreshStatusResponse, error) {
	return &api.GetProviderRefreshStatusResponse{}, nil
}
func (g *deliveryGateway) UpdateProvider(ctx context.Context, req *api.UpdateProviderRequest) (*api.ProviderResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	marker := req.GetProvider().GetConfig()[gateway.DeliveryGenerationConfig]
	if marker == "" || marker == g.provider.GetConfig()[gateway.DeliveryGenerationConfig] || req.Provider.Metadata.ResourceVersion != g.provider.Metadata.ResourceVersion ||
		len(req.Provider.Credentials) != 0 || len(req.Provider.CredentialHandles) != 0 || strings.Contains(req.String(), "sensitive-") {
		return nil, fmt.Errorf("unexpected provider mutation")
	}
	got, err := g.driver.ResolveCredentials(ctx, g.query)
	if err != nil {
		return nil, err
	}
	value := got.GetCredentials()[0]
	if !proto.Equal(req.GetCredentialExpirationTimes()["ACCESS_TOKEN"], value.GetExpirationTime()) {
		return nil, fmt.Errorf("delivery expiry mismatch")
	}
	g.installed = append(g.installed, value.GetValue())
	g.provider.Config = map[string]string{gateway.DeliveryGenerationConfig: marker}
	g.provider.Metadata.ResourceVersion++
	v := g.provider.Metadata.ResourceVersion
	g.receipt = &api.ProviderMutationReceipt{ReceiptId: fmt.Sprintf("receipt-%d", v), MutationId: req.RequestId, Provider: "app", Workspace: "team-a",
		Desired: &api.ProviderDesiredIdentity{Sandbox: "running", SandboxId: "sandbox-1", ProviderId: "one", ProviderResourceVersion: v, ProviderEnvRevision: v, ConfigRevision: 9}}
	return &api.ProviderResponse{Provider: proto.Clone(g.provider).(*model.Provider), MutationId: req.RequestId, TargetReceipts: []*api.ProviderMutationReceipt{proto.Clone(g.receipt).(*api.ProviderMutationReceipt)}}, nil
}
func (g *deliveryGateway) GetSandboxProviderStatus(_ context.Context, r *api.GetSandboxProviderStatusRequest) (*api.GetSandboxProviderStatusResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.GetWorkspaceScope().GetWorkspace() != "team-a" || r.Provider != "app" || r.Sandbox != "running" || r.ReceiptId != g.receipt.ReceiptId {
		return nil, fmt.Errorf("incorrect receipt scope")
	}
	revision := g.receipt.Desired.ProviderEnvRevision
	g.checks++
	if g.checks == 1 {
		revision--
	}
	return &api.GetSandboxProviderStatusResponse{Status: &api.ProviderReadinessStatus{
		Receipt: proto.Clone(g.receipt).(*api.ProviderMutationReceipt), State: api.ProviderReadinessState_PROVIDER_READINESS_STATE_READY,
		Observed: &api.ProviderReadinessObservation{ProviderEnvRevision: revision, ConfigRevision: 9, PolicyActive: true, CredentialsInstalled: true, LaunchEnvironmentInstalled: true},
	}}, nil
}

type deliverySource struct {
	locator  string
	password string
}

func (s *deliverySource) Read(_ context.Context, ws, source, locator string) (string, error) {
	if ws != "team-a" || source != "vault" || locator != s.locator {
		return "", backend.ErrForbidden
	}
	return s.password, nil
}
func (*deliverySource) Resolve(context.Context, []backend.Reference) ([]string, error) {
	return nil, backend.ErrForbidden
}
func (*deliverySource) Forget(backend.Reference) {}

func TestKubernetesRotationReachesExistingHandle(t *testing.T) {
	var calls atomic.Int32
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		n := calls.Add(1)
		if (n == 1 && body["password"] != "sensitive-old") || (n > 1 && body["password"] != "sensitive-new") {
			t.Error("incorrect password generation")
		}
		fmt.Fprintf(w, `{"token":"sensitive-token-%d","expires_in":300}`, n)
	}))
	defer issuer.Close()
	source := &deliverySource{locator: "hcv:secret/data/directory#password", password: "sensitive-old"}
	profile := loginProfile(issuer.URL)
	profile.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
	store, err := gormstore.OpenMemory(t.Context(), []byte("fixture"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	codec, err := crypto.New(make([]byte, 32), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	registry := tokenregistry.New()
	service := driver.New(store, codec, driver.Options{MemoryTokens: registry, BrokerResolvers: func(string) driver.Resolver { return source }, ProfileLister: func(context.Context, string) ([]*api.ProviderProfile, error) {
		return []*api.ProviderProfile{profile}, nil
	}})
	stored, err := service.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: "team-a", ProviderId: "one", Provider: "app", CredentialKey: "ACCESS_TOKEN", Value: "bridge:access_token"})
	if err != nil {
		t.Fatal(err)
	}
	query := &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{Workspace: "team-a", ProviderId: "one", Provider: "app", CredentialKey: "ACCESS_TOKEN", RequestId: "fixture", Handle: stored.Handle}}}
	g := &deliveryGateway{profile: profile, provider: testProvider("one", "app"), driver: service, query: query}
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	api.RegisterOpenShellServer(server, g)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	conn, err := grpc.NewClient("passthrough:///fixture", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client, err := gateway.NewClientFromConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	c, err := NewControllerWithGateway(client, source, "vault", slog.New(slog.NewJSONHandler(&logs, nil)), nil, registry)
	if err != nil {
		t.Fatal(err)
	}
	c.ConfigureRefresh(false, true)
	now := time.Now()
	c.now = func() time.Time { return now }
	registry.SetNowForTest(c.now)
	check := func(want int) {
		t.Helper()
		c.observations.Wait()
		g.mu.Lock()
		defer g.mu.Unlock()
		if len(g.installed) != want || int(calls.Load()) != want || g.installed[want-1] != fmt.Sprintf("sensitive-token-%d", want) ||
			g.checks != want+1 || strings.Count(logs.String(), `"supervisor_applied":true`) != want || strings.Contains(logs.String(), "sensitive-") {
			t.Fatalf("want %d installations, got %d logins, %d deliveries and %d status checks", want, calls.Load(), len(g.installed), g.checks)
		}
	}
	if err := c.reconcileAllWorkspaces(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(1)
	now = now.Add(time.Minute)
	c.refreshKnownInstances(t.Context(), "")
	check(1)
	source.password = "sensitive-new"
	now = now.Add(time.Minute)
	c.refreshKnownInstances(t.Context(), "")
	check(2)
	// Changing the input path and lead must not require replacing the handle.
	source.locator = "hcv:secret/data/rotated#new-password"
	g.mu.Lock()
	g.profile.Annotations[credentialAnnotation("access_token", "password_ref")] = source.locator
	g.profile.Credentials[0].Refresh.RefreshBefore = durationpb.New(90 * time.Second)
	g.mu.Unlock()
	if err := c.reconcileAllWorkspaces(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(3)
	now = now.Add(209 * time.Second)
	c.refreshKnownInstances(t.Context(), "")
	check(3)
	now = now.Add(time.Second)
	c.refreshKnownInstances(t.Context(), "")
	check(4)

	// A timeout keeps the same handle live, while an explicit removal retires it.
	for _, code := range []codes.Code{codes.Unavailable, codes.NotFound} {
		g.mu.Lock()
		g.profileErr = status.Error(code, "profile lookup")
		g.mu.Unlock()
		if err := c.reconcileAllWorkspaces(t.Context()); err != nil {
			t.Fatal(err)
		}
		res, err := service.ResolveCredentials(t.Context(), query)
		if code == codes.Unavailable && (err != nil || res.GetCredentials()[0].GetValue() != "sensitive-token-4") {
			t.Fatal("transient profile failure dropped the latest token")
		}
		if code == codes.NotFound && err == nil {
			t.Fatal("removed profile left a live handle")
		}
	}
}
