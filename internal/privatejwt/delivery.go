package privatejwt

import (
	"context"
	"log/slog"
	"time"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
)

type deliveryReader interface {
	DeliveryState(context.Context, gateway.Target, string, gateway.DeliveryTarget) (openshell.ProviderReadinessState, error)
}

// Only the controller's publication loop starts observers. Stop them when a
// binding is retired or replaced. Readiness never blocks token scheduling.
func (c *Controller) observeDeliveryLocked(ctx context.Context, current *instance, pub gateway.Publication) {
	if !current.target.TrackReadiness || len(pub.Targets) == 0 {
		return
	}
	reader, ok := c.gateway.(deliveryReader)
	if !ok {
		return
	}
	if current.stopObservation != nil {
		current.stopObservation()
	}
	target := current.target
	ctx, cancel := context.WithTimeout(ctx, min(30*time.Second, current.expiresAt.Sub(c.now())))
	current.stopObservation = cancel
	c.observations.Go(func() {
		defer cancel()
		c.observeTargets(ctx, reader, target, pub)
	})
}

func (c *Controller) observeTargets(ctx context.Context, reader deliveryReader, target gateway.Target, pub gateway.Publication) {
	pending := append([]gateway.DeliveryTarget(nil), pub.Targets...)
	for delay := time.Second; ; delay = min(5*time.Second, delay*2) {
		remaining := pending[:0]
		for i, d := range pending {
			select {
			case <-ctx.Done():
				c.logUnconfirmed(ctx, target, pub, len(remaining)+len(pending)-i)
				return
			case c.statusSlots <- struct{}{}:
			}
			state, err := reader.DeliveryState(ctx, target, pub.MutationID, d)
			<-c.statusSlots
			if err != nil || state == openshell.ProviderReadinessState_PROVIDER_READINESS_STATE_UNSPECIFIED ||
				state == openshell.ProviderReadinessState_PROVIDER_READINESS_STATE_PENDING ||
				state == openshell.ProviderReadinessState_PROVIDER_READINESS_STATE_PERSISTED {
				remaining = append(remaining, d)
				continue
			}
			ready := state == openshell.ProviderReadinessState_PROVIDER_READINESS_STATE_READY
			level := slog.LevelWarn
			if ready {
				level = slog.LevelInfo
			}
			c.loggerOrDiscard().Log(ctx, level, KindKubernetesTokenRefresh+" sandbox_delivery",
				"workspace", observe.SafeLabel(target.Workspace), "provider_id", observe.SafeLabel(target.ProviderID),
				"mutation_id", safeMutationID(pub.MutationID), "sandbox", observe.SafeLabel(d.Sandbox), "receipt_id", observe.SafeLabel(d.ReceiptID),
				"provider_env_revision", d.ProviderEnvRevision, "state", state.String(), "supervisor_applied", ready)
		}
		pending = remaining
		if len(pending) == 0 {
			return
		}
		select {
		case <-ctx.Done():
			c.logUnconfirmed(ctx, target, pub, len(pending))
			return
		case <-time.After(delay):
		}
	}
}

func (c *Controller) logUnconfirmed(ctx context.Context, target gateway.Target, pub gateway.Publication, count int) {
	if ctx.Err() == context.DeadlineExceeded {
		c.loggerOrDiscard().Warn(KindKubernetesTokenRefresh+" sandbox_delivery_unconfirmed",
			"workspace", observe.SafeLabel(target.Workspace), "provider_id", observe.SafeLabel(target.ProviderID),
			"mutation_id", safeMutationID(pub.MutationID), "unconfirmed_targets", count)
	}
}
