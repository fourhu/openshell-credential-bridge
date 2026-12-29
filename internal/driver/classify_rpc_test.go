package driver

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	gwclient "github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type creationOrderGateway struct {
	openshell.UnimplementedOpenShellServer
	profiles []*openshell.ProviderProfile
	gets     atomic.Int32
	lists    atomic.Int32
}

func (g *creationOrderGateway) ListProviderProfiles(_ context.Context, req *openshell.ListProviderProfilesRequest) (*openshell.ListProviderProfilesResponse, error) {
	g.lists.Add(1)
	if req.GetWorkspaceScope().GetWorkspace() != "tenant" {
		return nil, status.Error(codes.PermissionDenied, "wrong workspace")
	}
	return &openshell.ListProviderProfilesResponse{Profiles: g.profiles}, nil
}

func (g *creationOrderGateway) GetProvider(context.Context, *openshell.GetProviderRequest) (*openshell.ProviderResponse, error) {
	g.gets.Add(1)
	return nil, status.Error(codes.NotFound, "provider is not persisted until Store succeeds")
}

func TestFirstStoreOverRPCWithoutPersistedProvider(t *testing.T) {
	const ref = "集群 A / 只读 #1"
	fake := &creationOrderGateway{profiles: []*openshell.ProviderProfile{declaredProfile("KUBE_TOKEN", ref)}}
	d := testDriver(t, nil, true)
	d.options.MemoryTokens = tokenregistry.New()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	openshell.RegisterOpenShellServer(server, fake)
	pb.RegisterCredentialDriverServer(server, d)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	t.Cleanup(func() { _ = listener.Close() })
	conn, err := grpc.NewClient("passthrough:///creation-order", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	metadata, err := gwclient.NewClientFromConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	d.options.ProfileLister = metadata.ListProviderProfiles
	client := pb.NewCredentialDriverClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stored, err := client.StoreCredential(ctx, storeReq("KUBE_TOKEN", ref))
	if err != nil || !strings.HasPrefix(stored.GetHandle().GetHandle(), tokenPrefix) {
		t.Fatalf("first Store requires a persisted Provider: %v", err)
	}
	if fake.gets.Load() != 0 || fake.lists.Load() != 1 {
		t.Fatalf("unexpected create ordering: gets=%d lists=%d", fake.gets.Load(), fake.lists.Load())
	}
	query := &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
		RequestId: "creation", Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN", Handle: stored.GetHandle(),
	}}}
	if _, err := client.ResolveCredentials(ctx, query); status.Code(err) != codes.Unavailable {
		t.Fatalf("pre-registration Resolve = %v", err)
	}
	// Simulate Provider persistence and controller registration after Store.
	owner := tokenregistry.Owner{Workspace: "tenant", ProviderID: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN"}
	if err := d.options.MemoryTokens.Register(owner, "k8s-team-a", "v1", ref, func(context.Context) (tokenregistry.Value, error) {
		return tokenregistry.Value{Token: "synthetic-cluster-token", ExpiresAt: time.Now().Add(time.Minute)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := client.ResolveCredentials(ctx, query)
	if err != nil || got.GetCredentials()[0].GetValue() != "synthetic-cluster-token" {
		t.Fatalf("post-registration Resolve = %v", err)
	}
}
