package active

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	api "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type hcvScopeGateway struct {
	api.UnimplementedOpenShellServer
	provider *model.Provider
	updates  atomic.Int32
}

func (s *hcvScopeGateway) GetProvider(context.Context, *api.GetProviderRequest) (*api.ProviderResponse, error) {
	return &api.ProviderResponse{Provider: proto.Clone(s.provider).(*model.Provider)}, nil
}

func (s *hcvScopeGateway) UpdateProvider(_ context.Context, req *api.UpdateProviderRequest) (*api.ProviderResponse, error) {
	s.updates.Add(1)
	s.provider.Metadata.ResourceVersion++
	s.provider.Config = req.GetProvider().GetConfig()
	return &api.ProviderResponse{Provider: proto.Clone(s.provider).(*model.Provider)}, nil
}

func TestHCVPublicationTargetPreservesProfileWorkspace(t *testing.T) {
	for _, scope := range []string{"", "team-a"} {
		name := "platform"
		if scope != "" {
			name = "workspace"
		}
		t.Run(name, func(t *testing.T) {
			p := &model.Provider{Metadata: &model.ObjectMeta{Id: "p1", Name: "app", Workspace: "team-a", ResourceVersion: 1}, Type: "hcv-profile", ProfileWorkspace: scope}
			s := &hcvScopeGateway{provider: p}
			listener := bufconn.Listen(1 << 20)
			server := grpc.NewServer()
			api.RegisterOpenShellServer(server, s)
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(server.Stop)
			t.Cleanup(func() { _ = listener.Close() })
			conn, err := grpc.NewClient("passthrough:///hcv-source", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return listener.DialContext(ctx)
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			client, err := gateway.NewClientFromConn(conn)
			if err != nil {
				t.Fatal(err)
			}
			publicationTarget := target(p, "PAT")
			for _, revision := range []uint64{1, 2} {
				generation, err := gateway.NewHCVGeneration()
				if err != nil {
					t.Fatal(err)
				}
				if err := client.PublishHCVHint(t.Context(), publicationTarget, revision, generation); err != nil {
					t.Fatalf("HCV cold/rotation publication rejected: %v", err)
				}
			}
			if s.updates.Load() != 2 || publicationTarget.ProfileWorkspace != scope {
				t.Fatalf("HCV source lost: updates=%d profile_workspace=%q", s.updates.Load(), publicationTarget.ProfileWorkspace)
			}
			// The same check must still fail closed if the source changes.
			wrong := publicationTarget
			wrong.ProfileWorkspace = "other-workspace"
			generation, err := gateway.NewHCVGeneration()
			if err != nil {
				t.Fatal(err)
			}
			if err := client.PublishHCVHint(t.Context(), wrong, 3, generation); err == nil || s.updates.Load() != 2 {
				t.Fatal("HCV publication accepted a changed profile source")
			}
		})
	}
}
