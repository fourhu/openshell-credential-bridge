package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func declaredProfile(env, ref string) *openshell.ProviderProfile {
	return &openshell.ProviderProfile{
		Id: "k8s-team-a",
		Credentials: []*openshell.ProviderProfileCredential{{
			Name: "kube_token", EnvVars: []string{env},
		}},
		Annotations: map[string]string{
			"openshell.ai/credential-bridge/v1/credentials.kube_token.kind":             "kubernetes_token_refresh",
			"openshell.ai/credential-bridge/v1/credentials.kube_token.access_token_ref": ref,
		},
	}
}

type putCounter struct {
	storage.ObjectStore
	puts *int
}

func (p *putCounter) Put(ctx context.Context, write storage.Write) error {
	*p.puts++
	return p.ObjectStore.Put(ctx, write)
}

func TestClassifyFirstStoreBeforeProviderExists(t *testing.T) {
	d := testDriver(t, nil, true)
	var logs bytes.Buffer
	d.options.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	d.options.ProfileLister = func(_ context.Context, workspace string) ([]*openshell.ProviderProfile, error) {
		if workspace != "tenant" {
			t.Fatalf("listed wrong workspace %q", workspace)
		}
		return []*openshell.ProviderProfile{declaredProfile("KUBE_TOKEN", "team-a-kube-token")}, nil
	}
	storedResp, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
		Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN", Value: "team-a-kube-token",
	})
	if err != nil || !strings.HasPrefix(storedResp.Handle.Handle, tokenPrefix) || strings.Contains(storedResp.Handle.Handle, "team-a-kube-token") {
		t.Fatalf("first store handle=%v err=%v", storedResp, err)
	}
	if strings.Contains(logs.String(), "team-a-kube-token") {
		t.Fatal("classification log contains the credential value")
	}
	req := &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
		RequestId: "r", Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN", Handle: storedResp.Handle,
	}}}
	if _, err := d.ResolveCredentials(t.Context(), req); status.Code(err) != codes.Unavailable {
		t.Fatalf("missing binding: %v", err)
	}
	if strings.Contains(logs.String(), "team-a-kube-token") {
		t.Fatal("resolve log contains the credential value")
	}
	var event map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &event); err != nil {
		t.Fatalf("missing structured error log: %v", err)
	}
	for key, want := range map[string]string{
		"level": "ERROR", "msg": "credential token binding unavailable", "workspace": "tenant",
		"provider_id": "uuid", "provider_name": "provider", "credential_key": "KUBE_TOKEN",
		"request_id": "r", "error_category": "binding_unavailable",
	} {
		if event[key] != want {
			t.Errorf("log field %s = %v, want %s", key, event[key], want)
		}
	}
	for _, key := range []string{"value", "reference", "token", "error"} {
		if _, ok := event[key]; ok {
			t.Errorf("secret-bearing field %s logged", key)
		}
	}
	owner := tokenregistry.Owner{Workspace: "tenant", ProviderID: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN"}
	expiry := time.Now().Add(time.Minute)
	d.options.MemoryTokens = tokenregistry.New()
	if err := d.options.MemoryTokens.Register(owner, "k8s-team-a", "v1", "team-a-kube-token", func(context.Context) (tokenregistry.Value, error) {
		return tokenregistry.Value{Token: "minted-token", ExpiresAt: expiry}, nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.ResolveCredentials(t.Context(), req)
	if err != nil || got.Credentials[0].Value != "minted-token" {
		t.Fatalf("registered resolve: %v", err)
	}
	reopened := New(d.store, d.codec, d.options)
	reopened.options.MemoryTokens = tokenregistry.New()
	if _, err := reopened.ResolveCredentials(t.Context(), req); status.Code(err) != codes.Unavailable {
		t.Fatal("token survived restart")
	}
	cased, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
		Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "KUBE_TOKEN", Value: "Team-A-Kube-Token",
	})
	if err != nil || !strings.HasPrefix(cased.Handle.Handle, managedPrefix) {
		t.Fatalf("case variant = %v %v", cased, err)
	}
}

func TestClassifyRejectsAmbiguityKeyMismatchAndListFailure(t *testing.T) {
	d := testDriver(t, nil, true)
	base := d.store
	puts := 0
	d.store = &putCounter{ObjectStore: base, puts: &puts}
	one := declaredProfile("KUBE_TOKEN", "team-a-kube-token")
	other := declaredProfile("KUBE_TOKEN", "team-a-kube-token")
	other.Id = "other-profile"
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return []*openshell.ProviderProfile{one, other}, nil
	}
	_, err := d.StoreCredential(t.Context(), storeReq("KUBE_TOKEN", "team-a-kube-token"))
	if status.Code(err) != codes.InvalidArgument || puts != 0 {
		t.Fatalf("ambiguous store err=%v puts=%d", err, puts)
	}
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return []*openshell.ProviderProfile{declaredProfile("OTHER_TOKEN", "team-a-kube-token")}, nil
	}
	_, err = d.StoreCredential(t.Context(), storeReq("KUBE_TOKEN", "team-a-kube-token"))
	if status.Code(err) != codes.InvalidArgument || puts != 0 {
		t.Fatalf("key mismatch err=%v puts=%d", err, puts)
	}
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return nil, status.Error(codes.Unavailable, "profile list page failed")
	}
	_, err = d.StoreCredential(t.Context(), storeReq("KUBE_TOKEN", "team-a-kube-token"))
	if status.Code(err) != codes.Unavailable || puts != 0 {
		t.Fatalf("list failure err=%v puts=%d", err, puts)
	}
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return nil, status.Error(codes.PermissionDenied, "denied")
	}
	_, err = d.StoreCredential(t.Context(), storeReq("KUBE_TOKEN", "plain-secret"))
	if status.Code(err) != codes.PermissionDenied || puts != 0 {
		t.Fatalf("permission list failure err=%v puts=%d", err, puts)
	}
	var logs bytes.Buffer
	d.options.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return nil, status.Error(codes.Unavailable, "Bearer private-list-failure team-a-kube-token")
	}
	_, err = d.StoreCredential(t.Context(), storeReq("KUBE_TOKEN", "team-a-kube-token"))
	if status.Code(err) != codes.Unavailable || puts != 0 || strings.Contains(err.Error(), "Bearer") || strings.Contains(logs.String(), "private-list-failure") || strings.Contains(logs.String(), "team-a-kube-token") {
		t.Fatalf("failed list leaked or wrote: puts=%d code=%s", puts, status.Code(err))
	}
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return []*openshell.ProviderProfile{one}, nil
	}
	recovered, err := d.StoreCredential(t.Context(), storeReq("KUBE_TOKEN", "team-a-kube-token"))
	if err != nil || puts != 1 || !strings.HasPrefix(recovered.GetHandle().GetHandle(), tokenPrefix) {
		t.Fatalf("retry after list recovery failed: err=%v puts=%d", err, puts)
	}
}

func TestClassifyEmptyListKeepsHCVAndPlaintext(t *testing.T) {
	d := testDriver(t, nil, true)
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return nil, nil
	}
	plain := stored(t, d, "ACCESS_TOKEN", "ordinary-secret")
	if !strings.HasPrefix(plain.Handle.Handle, managedPrefix) {
		t.Fatal(plain.Handle.Handle)
	}
	hcv := stored(t, d, "ACCESS_TOKEN", "hcv:secret/data/team/a#pat")
	if !strings.HasPrefix(hcv.Handle.Handle, referencePrefix) {
		t.Fatal(hcv.Handle.Handle)
	}
}

func TestExistingHandleCannotChangeBackend(t *testing.T) {
	d := testDriver(t, nil, true)
	hcv := stored(t, d, "ACCESS_TOKEN", "hcv:secret/data/team/a#pat")
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return []*openshell.ProviderProfile{declaredProfile("ACCESS_TOKEN", "hcv:secret/data/team/a#pat")}, nil
	}
	_, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
		Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "ACCESS_TOKEN",
		Value: "hcv:secret/data/team/a#pat", ExistingHandle: hcv.Handle,
	})
	if err != nil {
		t.Fatalf("existing HCV handle must retain its backend: %v", err)
	}
	plain := stored(t, d, "OTHER", "ordinary-secret")
	owner := rpcOwner("tenant", "uuid", "provider", "OTHER")
	key, err := d.parseHandle(plain.Handle, owner)
	if err != nil {
		t.Fatal(err)
	}
	before, err := d.get(t.Context(), key, owner)
	if err != nil {
		t.Fatal(err)
	}
	puts := 0
	d.store = &putCounter{ObjectStore: d.store, puts: &puts}
	d.options.ProfileLister = func(context.Context, string) ([]*openshell.ProviderProfile, error) {
		return []*openshell.ProviderProfile{declaredProfile("OTHER", "team-a-kube-token")}, nil
	}
	_, err = d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
		Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: "OTHER",
		Value: "team-a-kube-token", ExistingHandle: plain.Handle,
	})
	if status.Code(err) != codes.FailedPrecondition || puts != 0 {
		t.Fatalf("existing managed handle changed backend: err=%v writes=%d", err, puts)
	}
	after, err := d.get(t.Context(), key, owner)
	if err != nil {
		t.Fatal(err)
	}
	if before.ResourceVersion != after.ResourceVersion || !bytes.Equal(before.Payload, after.Payload) {
		t.Fatal("rejected token update mutated the stored managed object")
	}
	got, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{plain}})
	if err != nil || got.Credentials[0].Value != "ordinary-secret" {
		t.Fatalf("managed object no longer resolves to its original value: %v", err)
	}
}

func storeReq(key, value string) *pb.StoreCredentialRequest {
	return &pb.StoreCredentialRequest{Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: key, Value: value}
}
