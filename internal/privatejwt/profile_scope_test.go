package privatejwt

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	api "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	gw "github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type profileCatalogGateway struct {
	*fakeControllerGateway
	catalog     []*api.ProviderProfile
	catalogErr  error
	catalogRead int
	lister      func(context.Context, string) ([]*api.ProviderProfile, error)
}

func (g *profileCatalogGateway) ListProviderProfiles(ctx context.Context, workspace string) ([]*api.ProviderProfile, error) {
	g.catalogRead++
	if workspace != "team-a" {
		return nil, status.Error(codes.PermissionDenied, "cross-workspace profile read")
	}
	if g.catalogErr != nil {
		return nil, g.catalogErr
	}
	if g.lister != nil {
		return g.lister(ctx, workspace)
	}
	return g.catalog, nil
}

type profilePageServer struct {
	api.UnimplementedOpenShellServer
	platform, workspace *api.ProviderProfile
}

func (s *profilePageServer) ListProviderProfiles(_ context.Context, req *api.ListProviderProfilesRequest) (*api.ListProviderProfilesResponse, error) {
	if req.GetWorkspaceScope().GetWorkspace() != "team-a" {
		return nil, status.Error(codes.PermissionDenied, "only the owner workspace is allowed")
	}
	if req.GetPageToken() == "" {
		return &api.ListProviderProfilesResponse{Profiles: []*api.ProviderProfile{s.platform}, NextPageToken: "workspace-page"}, nil
	}
	if req.GetPageToken() == "workspace-page" {
		return &api.ListProviderProfilesResponse{Profiles: []*api.ProviderProfile{s.workspace}}, nil
	}
	return nil, status.Error(codes.InvalidArgument, "unexpected page")
}

func paginatedProfileLister(t *testing.T, platform, workspace *api.ProviderProfile) func(context.Context, string) ([]*api.ProviderProfile, error) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	api.RegisterOpenShellServer(server, &profilePageServer{platform: platform, workspace: workspace})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	t.Cleanup(func() { _ = listener.Close() })
	conn, err := grpc.NewClient("passthrough:///profile-scopes", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client, err := gw.NewClientFromConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	return client.ListProviderProfiles
}

func TestControllerSelectsProviderProfileOrigin(t *testing.T) {
	for _, kind := range []string{KindPrivateJWTRefresh, KindKubernetesTokenRefresh} {
		t.Run(kind, func(t *testing.T) {
			issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"token": "access-" + body["username"], "expires_in": 600})
			}))
			defer issuer.Close()
			makeProfile := func(scope, ref string) *api.ProviderProfile {
				p := testProfile()
				if kind == KindKubernetesTokenRefresh {
					p = loginProfile(issuer.URL)
					p.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
					p.Annotations[credentialAnnotation("access_token", "username")] = scope + "-user"
				}
				p.Scope = scope
				p.Annotations[credentialAnnotation("access_token", "access_token_ref")] = ref
				return p
			}
			platform := makeProfile("platform", "platform-ref")
			workspace := makeProfile("workspace", "workspace-ref")
			platformProvider := testProvider("global-id", "global")
			workspaceProvider := testProvider("local-id", "local")
			workspaceProvider.ProfileWorkspace = "team-a"
			g := &profileCatalogGateway{
				fakeControllerGateway: &fakeControllerGateway{providers: []*model.Provider{platformProvider, workspaceProvider}, profile: workspace},
				lister:                paginatedProfileLister(t, platform, workspace),
			}
			c, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: g}}, &fakeControllerReader{values: []string{"source"}}, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.ConfigureRefresh(true, true)
			c.minterFactory = func(contract Contract) (Minter, error) { return labeledMinter{label: contract.AccessTokenRef}, nil }
			c.gateway = g
			if err := c.reconcileAllWorkspaces(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct{ id, name, ref, wrong string }{
				{"global-id", "global", "platform-ref", "workspace-ref"},
				{"local-id", "local", "workspace-ref", "platform-ref"},
			} {
				owner := tokenregistry.Owner{Workspace: "team-a", ProviderID: tc.id, Provider: tc.name, CredentialKey: "ACCESS_TOKEN"}
				value, matched, err := c.tokens.Lookup(t.Context(), owner, tc.ref)
				if err != nil || !matched || value.Token == "" {
					t.Fatalf("wrong profile origin for %s: matched=%v err=%v", tc.name, matched, err)
				}
				if _, matched, err := c.tokens.Lookup(t.Context(), owner, tc.wrong); matched || err != nil {
					t.Fatalf("bound %s to the other profile origin", tc.name)
				}
			}
			if len(c.instances) != 2 {
				t.Fatalf("same-ID profile sources conflicted: instances=%d", len(c.instances))
			}
			// A failed catalogue is not an empty catalogue and must not retire bindings.
			g.catalogErr = status.Error(codes.Unavailable, "catalogue page failed")
			c.reconcileWorkspace(t.Context(), c.workspaces[0])
			if len(c.instances) != 2 {
				t.Fatal("failed catalogue retired existing bindings")
			}
		})
	}
}

func TestControllerProfileOriginFallbackAndIsolation(t *testing.T) {
	cases := []struct {
		name, profileWorkspace, scope string
		want                          bool
	}{
		{"platform_global", "", "platform", true},
		{"platform_effective_in_workspace", "team-a", "platform", true},
		{"workspace_effective", "team-a", "workspace", true},
		{"empty_does_not_select_workspace", "", "workspace", false},
		{"other_workspace_is_rejected", "team-b", "workspace", false},
		{"static_global", "", "", true},
		{"static_workspace", "team-a", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profile := testProfile()
			profile.Scope = tc.scope
			provider := testProvider("one", "app")
			provider.ProfileWorkspace = tc.profileWorkspace
			g := &profileCatalogGateway{fakeControllerGateway: &fakeControllerGateway{providers: []*model.Provider{provider}, profile: profile}, catalog: []*api.ProviderProfile{profile}}
			c, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: g}}, &fakeControllerReader{values: []string{"source"}}, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
			c.reconcileWorkspace(t.Context(), c.workspaces[0])
			_, matched, err := c.tokens.Lookup(t.Context(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "one", Provider: "app", CredentialKey: "ACCESS_TOKEN"}, profile.Annotations[credentialAnnotation("access_token", "access_token_ref")])
			if err != nil || matched != tc.want {
				t.Fatalf("profile origin matched=%v want=%v err=%v", matched, tc.want, err)
			}
		})
	}
}

type cyclicProviderGateway struct {
	*fakeControllerGateway
	calls int
}

func (g *cyclicProviderGateway) ListProviders(context.Context, string) ([]*model.Provider, string, error) {
	g.calls++
	if g.calls > 4 {
		return nil, "", status.Error(codes.ResourceExhausted, "fixture fuse")
	}
	return []*model.Provider{testProvider("partial", "partial")}, "loop", nil
}

func TestProviderPaginationRejectsRepeatedCursor(t *testing.T) {
	g := &cyclicProviderGateway{fakeControllerGateway: &fakeControllerGateway{}}
	c := &Controller{}
	providers, err := c.listProviders(t.Context(), g)
	if err == nil || len(providers) != 0 || g.calls != 2 {
		t.Fatalf("provider page loop was not rejected atomically: pages=%d providers=%d err=%v", g.calls, len(providers), err)
	}
}
