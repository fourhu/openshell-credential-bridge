package gateway

import (
	"context"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
)

// DeliveryState checks the immutable receipt for this mutation. A different
// revision or an earlier supervisor observation cannot confirm the update.
func (c *Client) DeliveryState(ctx context.Context, target Target, mutation string, d DeliveryTarget) (openshell.ProviderReadinessState, error) {
	const unknown = openshell.ProviderReadinessState_PROVIDER_READINESS_STATE_UNSPECIFIED
	if d.ReceiptID == "" || d.Sandbox == "" || d.SandboxID == "" || mutation == "" {
		return unknown, ErrBinding
	}
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.GetSandboxProviderStatus(rpcCtx, &openshell.GetSandboxProviderStatusRequest{
		WorkspaceScope: namedWorkspaceScope(target.Workspace), Provider: target.ProviderName, Sandbox: d.Sandbox, ReceiptId: d.ReceiptID,
	})
	if err != nil {
		return unknown, sanitizeRPCError(err, "cannot inspect sandbox delivery")
	}
	status := response.GetStatus()
	receipt := status.GetReceipt()
	desired := receipt.GetDesired()
	if receipt.GetReceiptId() != d.ReceiptID || receipt.GetMutationId() != mutation ||
		receipt.GetWorkspace() != target.Workspace || receipt.GetProvider() != target.ProviderName ||
		desired.GetProviderId() != target.ProviderID || desired.GetSandboxId() != d.SandboxID || desired.GetSandbox() != d.Sandbox ||
		desired.GetProviderResourceVersion() != d.ProviderResourceVersion || desired.GetProviderEnvRevision() != d.ProviderEnvRevision ||
		desired.GetConfigRevision() != d.ConfigRevision {
		return unknown, ErrBinding
	}
	if status.GetState() == openshell.ProviderReadinessState_PROVIDER_READINESS_STATE_READY {
		obs := status.GetObserved()
		if !obs.GetCredentialsInstalled() || !obs.GetPolicyActive() || !obs.GetLaunchEnvironmentInstalled() ||
			obs.GetProviderEnvRevision() != d.ProviderEnvRevision || obs.GetConfigRevision() != d.ConfigRevision ||
			obs.GetAttachmentEpoch() != desired.GetAttachmentEpoch() || obs.GetPolicyHash() != desired.GetPolicyHash() {
			return unknown, ErrUncertain
		}
	}
	return status.GetState(), nil
}
