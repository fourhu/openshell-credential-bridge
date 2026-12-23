package privatejwt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"log/slog"
	"strings"
	"testing"
	"time"
)

type diagnosticDocumentReader struct {
	data map[string]any
	err  error
}

func (r diagnosticDocumentReader) Read(context.Context, string, string) (map[string]any, error) {
	return r.data, r.err
}

type diagnosticKeyReader struct{ resolver *cache.Resolver }

func (r diagnosticKeyReader) Read(ctx context.Context, _, _, locator string) (string, error) {
	ref, err := hcv.ParseReference(locator)
	if err != nil {
		return "", err
	}
	values, err := r.resolver.Resolve(cache.FreshContext(ctx), []backend.Reference{ref})
	if err != nil {
		return "", err
	}
	return values[0], nil
}
func TestSourceFailureDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name          string
		data          map[string]any
		err           error
		reason, stage string
		status        int
	}{
		{name: "document404", err: backend.WithReadStatus(fmt.Errorf("https://invalid.example/path?token=TOKEN-CANARY: %w", fmt.Errorf("PEM-TOKEN-CANARY: %w", backend.ErrNotFound)), 404), reason: "document_not_found", stage: "source_read", status: 404},
		{name: "missingField", data: map[string]any{"other": "TOKEN-CANARY"}, reason: "field_missing", stage: "source_read"},
		{name: "invalidField", data: map[string]any{"private.key.pem": 42}, reason: "field_or_document_invalid", stage: "source_read"},
		{name: "invalidPEM", data: map[string]any{"private.key.pem": "PEM-TOKEN-CANARY"}, stage: "key_parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			resolver, err := cache.New(diagnosticDocumentReader{tc.data, tc.err}, "", cache.Options{})
			if err != nil {
				t.Fatal(err)
			}
			g := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("provider-1", "provider-one")}, profile: testProfile()}
			g.profile.Annotations[credentialAnnotation("access_token", "private_key_ref")] = "hcv:kv/team/data/entra/service.principal#private.key.pem"
			c, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: g}}, diagnosticKeyReader{resolver}, nil, slog.New(slog.NewJSONHandler(&logs, nil)), nil)
			if err != nil {
				t.Fatal(err)
			}
			c.registrations = nil // Dynamic profile source mode must come from the instance.
			c.reconcileWorkspace(t.Context(), c.workspaces[0])
			out := logs.String()
			for _, want := range []string{`"stage":"` + tc.stage + `"`, `"level":"WARN"`, `"mount":"kv/team"`, `"logical_path":"entra/service.principal"`, `"field":"private.key.pem"`, `"source_mode":"vault"`, `"credential_name":"access_token"`, `"workspace":"team-a"`, `"provider_id":"provider-1"`, `"profile_id":"profile"`} {
				if !strings.Contains(out, want) {
					t.Fatalf("missing %s: %s", want, out)
				}
			}
			if tc.reason != "" && !strings.Contains(out, `"read_reason":"`+tc.reason+`"`) {
				t.Fatal(out)
			}
			if tc.status == 404 && !strings.Contains(out, `"http_status":404`) {
				t.Fatal(out)
			}
			if tc.status == 0 && strings.Contains(out, `"http_status":404`) {
				t.Fatal("fabricated HTTP status")
			}
			for _, secret := range []string{"TOKEN-CANARY", "PEM-TOKEN-CANARY", "hcv:", "secret/data/keys", "access_token_ref", "hcv:kv/team/data/entra/service.principal#private.key.pem", "https://invalid.example"} {
				if strings.Contains(out, secret) {
					t.Fatalf("leaked %s", secret)
				}
			}
			if tc.name == "missingField" {
				_, err := resolver.Resolve(t.Context(), []backend.Reference{{Mount: "kv/team", Path: "entra/service.principal", Key: "private.key.pem"}})
				if !errors.Is(err, backend.ErrNotFound) || !errors.Is(err, backend.ErrFieldMissing) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestSourceDiagnosticUnwrapsExplicitTransforms(t *testing.T) {
	for _, selector := range []string{"private.key.pem", "base64(private.key.pem)", "base64url(private.key.pem)"} {
		var logs bytes.Buffer
		c := &Controller{logger: slog.New(slog.NewJSONHandler(&logs, nil))}
		reg := Registration{SourceMode: "vault", PrivateKeyRef: "hcv:kv/team/data/entra/service.principal#" + selector}
		contract := Contract{CredentialName: "entra_token"}
		err := fmt.Errorf("https://invalid.example/?token=TOKEN-CANARY: %w", fmt.Errorf("PEM-TOKEN-CANARY: %w", backend.WithReadStatus(backend.ErrNotFound, 404)))
		c.eventAttrs(slog.LevelWarn, "source_read_failed", "team-a", "provider-1", "entra", "ACCESS_TOKEN", "profile", err, 0, sourceFailureAttrs(contract, reg, "source_read", err)...)
		out := logs.String()
		for _, want := range []string{`"level":"WARN"`, `"mount":"kv/team"`, `"logical_path":"entra/service.principal"`, `"field":"private.key.pem"`, `"source_mode":"vault"`, `"http_status":404`} {
			if !strings.Contains(out, want) {
				t.Fatal(out)
			}
		}
		for _, secret := range []string{"TOKEN-CANARY", "PEM-TOKEN-CANARY", "https://", "hcv:", "base64(", "base64url("} {
			if strings.Contains(out, secret) {
				t.Fatalf("unsafe diagnostic: %s", out)
			}
		}
	}
}
