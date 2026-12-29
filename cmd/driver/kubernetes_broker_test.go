package main

import (
	"context"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
)

func TestLoginPasswordReadsOnlyFreshWorkspacePassword(t *testing.T) {
	const locator = "hcv:secret/data/team-a/ldap#password"
	document := map[string]any{}
	reads := 0
	resolver, err := cache.New(readerFunc(func(_ context.Context, mount, path string) (map[string]any, error) {
		reads++
		if mount != "secret" || path != "team-a/ldap" {
			t.Fatal("unexpected Vault location")
		}
		return document, nil
	}), "", cache.Options{TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	reader := privateJWTReader{resolvers: func(workspace string) driver.Resolver {
		if workspace == "team-a" {
			return resolver
		}
		return nil
	}}
	for _, password := range []string{"fixture", "rotated"} {
		document["password"] = password
		value, err := reader.Read(t.Context(), "team-a", "vault", locator)
		if err != nil || value != password {
			t.Fatalf("incorrect password read: %v", err)
		}
	}
	if reads != 2 {
		t.Fatalf("want one fresh Vault snapshot per login, got %d reads", reads)
	}
	if value, err := reader.Read(t.Context(), "team-b", "vault", locator); err == nil || value != "" {
		t.Fatal("released password to incorrect workspace")
	}
	delete(document, "password")
	if value, err := reader.Read(t.Context(), "team-a", "vault", locator); err == nil || value != "" {
		t.Fatal("used stale password after removal")
	}
}
