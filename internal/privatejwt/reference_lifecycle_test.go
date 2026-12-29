package privatejwt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	api "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestReferenceChangeRetiresOldHandleForBothProfileKinds(t *testing.T) {
	for _, kind := range []string{KindPrivateJWTRefresh, KindKubernetesTokenRefresh} {
		t.Run(kind, func(t *testing.T) {
			profile := testProfile()
			if kind == KindKubernetesTokenRefresh {
				issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var payload map[string]string
					if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"token": "access-" + payload["password"], "expires_in": 600})
				}))
				t.Cleanup(issuer.Close)
				profile = loginProfile(issuer.URL)
				profile.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
			}
			refKey := credentialAnnotation("access_token", "access_token_ref")
			profile.Annotations[refKey] = "bridge:access_token"
			registry := tokenregistry.New()
			store, err := gormstore.OpenMemory(t.Context(), []byte("reference-lifecycle"), true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			codec, err := crypto.New(make([]byte, 32), "reference-lifecycle")
			if err != nil {
				t.Fatal(err)
			}
			source := &deliverySource{}
			service := driver.New(store, codec, driver.Options{
				MemoryTokens: registry,
				BrokerResolvers: func(ws string) driver.Resolver {
					if ws == "team-a" {
						return source
					}
					return nil
				},
				ProfileLister: func(context.Context, string) ([]*api.ProviderProfile, error) {
					return []*api.ProviderProfile{profile}, nil
				},
			})
			// A Provider is not persisted yet: only its imported Profile exists.
			gateway := &fakeControllerGateway{profile: profile}
			makeQuery := func(ref string) *pb.ResolveCredentialsRequest {
				t.Helper()
				stored, err := service.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
					Workspace: "team-a", ProviderId: "one", Provider: "app", CredentialKey: "ACCESS_TOKEN", Value: ref,
				})
				if err != nil || !strings.HasPrefix(stored.GetHandle().GetHandle(), "token:v1:") {
					t.Fatalf("first Store did not create a token handle: %v", err)
				}
				return &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
					RequestId: "exact", Workspace: "team-a", ProviderId: "one", Provider: "app", CredentialKey: "ACCESS_TOKEN", Handle: stored.GetHandle(),
				}}}
			}
			old := makeQuery("bridge:access_token")
			if _, err := service.ResolveCredentials(t.Context(), old); status.Code(err) != codes.Unavailable {
				t.Fatalf("unregistered handle = %v", err)
			}
			gateway.providers = []*model.Provider{testProvider("one", "app")}
			reader := &fakeControllerReader{values: []string{"generation-a", "generation-b", "generation-c"}}
			controller, err := NewControllerWithRegistry(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gateway}}, reader, nil, nil, nil, registry)
			if err != nil {
				t.Fatal(err)
			}
			controller.ConfigureRefresh(true, true)
			controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
			reconcile := func() { controller.reconcileWorkspace(t.Context(), controller.workspaces[0]) }
			reconcile()
			if got, err := service.ResolveCredentials(t.Context(), old); err != nil || got.GetCredentials()[0].GetValue() != "access-generation-a" {
				t.Fatalf("registered handle = %v", err)
			}
			for _, ref := range []string{"hcv:secret/data/new#token", "hcv:任意 字符串 / #1"} {
				profile.Annotations[refKey] = ref
				reconcile()
				if _, err := service.ResolveCredentials(t.Context(), old); status.Code(err) != codes.Unavailable {
					t.Fatalf("old reference remained bound after declaration changed: %v", err)
				}
				next := makeQuery(ref)
				if got, err := service.ResolveCredentials(t.Context(), next); err != nil || !strings.HasPrefix(got.GetCredentials()[0].GetValue(), "access-generation-") {
					t.Fatalf("new exact hcv-prefixed reference = %v", err)
				}
				old = next
			}
			delete(profile.Annotations, refKey)
			reconcile()
			if _, err := service.ResolveCredentials(t.Context(), old); status.Code(err) != codes.Unavailable {
				t.Fatalf("removed reference remained bound: %v", err)
			}
		})
	}
}
