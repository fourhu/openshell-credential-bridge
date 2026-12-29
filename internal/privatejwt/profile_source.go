package privatejwt

import (
	"context"

	api "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A named-workspace catalogue includes platform fallbacks without requesting
// platform-admin access. Production uses gateway.Client's complete paginated
// list. Older in-process Gateway implementations may only provide Get.
func visibleProfiles(ctx context.Context, client Gateway, workspace string) ([]*api.ProviderProfile, bool, error) {
	if scoped, ok := client.(*scopedGateway); ok {
		client = scoped.parent
	}
	lister, ok := client.(interface {
		ListProviderProfiles(context.Context, string) ([]*api.ProviderProfile, error)
	})
	if !ok {
		return nil, false, nil
	}
	profiles, err := lister.ListProviderProfiles(ctx, workspace)
	return profiles, true, err
}

// Match OpenShell's exact source selection: static profiles ignore the marker;
// empty profile_workspace selects platform only, while a named marker selects
// workspace effective metadata, falling back to platform when unshadowed.
func selectProviderProfile(profiles []*api.ProviderProfile, id, profileWorkspace string) (*api.ProviderProfile, error) {
	var platform, workspace, static *api.ProviderProfile
	for _, profile := range profiles {
		if profile.GetId() != id {
			continue
		}
		var slot **api.ProviderProfile
		switch profile.GetScope() {
		case "platform":
			slot = &platform
		case "workspace":
			slot = &workspace
		case "":
			slot = &static
		default:
			return nil, status.Error(codes.FailedPrecondition, "unknown provider profile source")
		}
		if *slot != nil {
			return nil, status.Error(codes.FailedPrecondition, "ambiguous provider profile source")
		}
		*slot = profile
	}
	if static != nil {
		if platform != nil || workspace != nil {
			return nil, status.Error(codes.FailedPrecondition, "ambiguous static provider profile source")
		}
		return static, nil
	}
	if profileWorkspace != "" && workspace != nil {
		return workspace, nil
	}
	if platform != nil {
		return platform, nil
	}
	return nil, status.Error(codes.NotFound, "provider profile source not found")
}

type profileIdentity struct {
	id        string
	workspace string
}
