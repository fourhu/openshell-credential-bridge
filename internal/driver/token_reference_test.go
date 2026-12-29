package driver

import (
	"context"
	"strings"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestBridgeTokenReferenceValidation(t *testing.T) {
	d := testDriver(t, nil, true)
	for _, raw := range []string{"bridge:", "bridge:/root", "bridge:with space", "team-a-kube-token"} {
		got := stored(t, d, "ACCESS_TOKEN", raw)
		if strings.HasPrefix(got.Handle.Handle, tokenPrefix) {
			t.Errorf("undeclared value stored as a token reference: %q", raw)
		}
	}
}

func TestBridgeTokenReferenceNeverFallsBackToVault(t *testing.T) {
	r, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		t.Fatal("token selector reached ordinary Vault resolver")
		return nil, nil
	}), "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, r, false)
	const locator = "bridge:kube_token"
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return []*openshell.ProviderProfile{declaredProfile("KUBE_TOKEN", locator)}, nil
	}
	q := stored(t, d, "KUBE_TOKEN", locator)
	if !strings.HasPrefix(q.Handle.Handle, tokenPrefix) || strings.Contains(q.Handle.Handle, locator) {
		t.Fatal("expected opaque token handle")
	}
	req := &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{q}}
	unavailable := func() {
		t.Helper()
		if _, err := d.ResolveCredentials(t.Context(), req); status.Code(err) != codes.Unavailable {
			t.Fatalf("expected missing binding: %v", err)
		}
	}
	unavailable()
	d.options.MemoryTokens = tokenregistry.New()
	owner := tokenregistry.Owner{Workspace: "tenant", ProviderID: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN"}
	expiry := time.Now().Add(time.Minute)
	if err := d.options.MemoryTokens.Register(owner, "k8s", "v1", locator, func(context.Context) (tokenregistry.Value, error) {
		return tokenregistry.Value{Token: "fixture-token", ExpiresAt: expiry}, nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.ResolveCredentials(t.Context(), req)
	if err != nil || got.Credentials[0].Value != "fixture-token" || !got.Credentials[0].ExpirationTime.AsTime().Equal(expiry) {
		t.Fatalf("token delivery failed: %v", err)
	}
	// Reopening the driver may reuse a handle, never a persisted token.
	reopened := New(d.store, d.codec, d.options)
	reopened.options.MemoryTokens = tokenregistry.New()
	if _, err := reopened.ResolveCredentials(t.Context(), req); status.Code(err) != codes.Unavailable {
		t.Fatal("token value survived restart")
	}
	if _, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN", Value: "bridge:wrong_name"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("undeclared value stored or misclassified: %v", err)
	}
	if _, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "OTHER", Value: locator}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("wrong environment key stored: %v", err)
	}
	other, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: "tenant", ProviderId: "other-id", Provider: "other", CredentialKey: "KUBE_TOKEN", Value: locator})
	if err != nil {
		t.Fatal(err)
	}
	req.Credentials[0] = &pb.ResolveCredentialRequest{RequestId: "other", Workspace: "tenant", ProviderId: "other-id", Provider: "other", CredentialKey: "KUBE_TOKEN", Handle: other.Handle}
	unavailable()
	req.Credentials[0] = q
	d.options.MemoryTokens.Unregister(owner, locator)
	unavailable()
	if _, err := d.DeleteCredential(t.Context(), &pb.DeleteCredentialRequest{Workspace: q.Workspace, ProviderId: q.ProviderId, Provider: q.Provider, CredentialKey: q.CredentialKey, Handle: q.Handle}); err != nil {
		t.Fatal(err)
	}
}
