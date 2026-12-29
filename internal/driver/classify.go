package driver

import (
	"context"
	"strings"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"log/slog"
)

func (d *Driver) classifyNewCredential(ctx context.Context, owner storage.Owner, value string) (string, credentialReference, error) {
	if value == "" {
		return "", credentialReference{}, status.Error(codes.InvalidArgument, "credential value is required")
	}
	profiles, err := d.listProfiles(ctx, owner)
	if err != nil {
		return "", credentialReference{}, err
	}
	matches := declarationsFor(profiles, value)
	switch len(matches) {
	case 0:
		return d.classifyUnmatched(owner.Workspace, value)
	case 1:
		if !envHas(matches[0].envVars, owner.CredentialKey) {
			d.logClassify(ctx, owner, "key_mismatch")
			return "", credentialReference{}, status.Error(codes.InvalidArgument, "credential reference does not match the declared environment key")
		}
		if d.resolverFor(owner.Workspace) == nil {
			return "", credentialReference{}, status.Error(codes.PermissionDenied, "workspace Broker identity required")
		}
		return storage.TypeTokenReference, credentialReference{}, nil
	default:
		d.logClassify(ctx, owner, "ambiguous")
		return "", credentialReference{}, status.Error(codes.InvalidArgument, "credential reference is ambiguous")
	}
}

func (d *Driver) listProfiles(ctx context.Context, owner storage.Owner) ([]*openshell.ProviderProfile, error) {
	if d.options.ProfileLister == nil {
		return nil, nil
	}
	profiles, err := d.options.ProfileLister(ctx, owner.Workspace)
	if err != nil {
		code := status.Code(err)
		if code != codes.PermissionDenied {
			code = codes.Unavailable
		}
		d.logClassify(ctx, owner, "profile_list_failed")
		return nil, status.Error(code, "cannot list provider profiles")
	}
	return profiles, nil
}

func (d *Driver) classifyUnmatched(workspace, value string) (string, credentialReference, error) {
	if strings.HasPrefix(value, "hcv:") {
		ref, err := d.authorizedReference(value, workspace)
		if err != nil {
			return "", credentialReference{}, err
		}
		return storage.TypeReference, ref, nil
	}
	if !d.options.AllowManaged {
		return "", credentialReference{}, status.Error(codes.PermissionDenied, "managed credential storage is disabled")
	}
	return storage.TypeManaged, credentialReference{}, nil
}

type tokenDeclaration struct {
	envVars   []string
	reference string
}

func declarationsFor(profiles []*openshell.ProviderProfile, value string) []tokenDeclaration {
	var matches []tokenDeclaration
	for _, profile := range profiles {
		for _, decl := range profileDeclarations(profile) {
			if decl.reference == value {
				matches = append(matches, decl)
			}
		}
	}
	return matches
}

func profileDeclarations(profile *openshell.ProviderProfile) []tokenDeclaration {
	if profile == nil {
		return nil
	}
	annotations := profile.GetAnnotations()
	var out []tokenDeclaration
	for _, cred := range profile.GetCredentials() {
		name := cred.GetName()
		if name == "" {
			continue
		}
		kind := strings.TrimSpace(annotations[annotationKey(name, "kind")])
		if kind != "private_jwt_refresh" && kind != "kubernetes_token_refresh" {
			continue
		}
		ref, ok := annotations[annotationKey(name, "access_token_ref")]
		if !ok || ref == "" {
			continue
		}
		out = append(out, tokenDeclaration{envVars: append([]string(nil), cred.GetEnvVars()...), reference: ref})
	}
	return out
}

func annotationKey(name, field string) string {
	return "openshell.ai/credential-bridge/v1/credentials." + name + "." + field
}

func envHas(env []string, key string) bool {
	for _, item := range env {
		if item == key {
			return true
		}
	}
	return false
}

func (d *Driver) logClassify(ctx context.Context, owner storage.Owner, category string) {
	if d.options.Logger == nil {
		return
	}
	d.options.Logger.LogAttrs(ctx, slog.LevelError, "credential reference classification failed",
		slog.String("workspace", observe.SafeLabel(owner.Workspace)),
		slog.String("provider_id", observe.SafeLabel(owner.ProviderID)),
		slog.String("provider_name", observe.SafeLabel(owner.Provider)),
		slog.String("credential_key", observe.SafeLabel(owner.CredentialKey)),
		slog.String("error_category", category))
}

func (d *Driver) logUnresolvedToken(ctx context.Context, owner storage.Owner, requestID string) {
	if d.options.Logger == nil {
		return
	}
	d.options.Logger.LogAttrs(ctx, slog.LevelError, "credential token binding unavailable",
		slog.String("workspace", observe.SafeLabel(owner.Workspace)),
		slog.String("provider_id", observe.SafeLabel(owner.ProviderID)),
		slog.String("provider_name", observe.SafeLabel(owner.Provider)),
		slog.String("credential_key", observe.SafeLabel(owner.CredentialKey)),
		slog.String("request_id", safeRequestID(requestID)),
		slog.String("error_category", "binding_unavailable"))
}
