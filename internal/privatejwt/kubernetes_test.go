package privatejwt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	sandbox "github.com/AIAgentRuntime/openshell-credential-bridge/gen/sandbox/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/protobuf/types/known/durationpb"
)

func loginProfile(loginURL string) *openshell.ProviderProfile {
	p := testProfile()
	p.Credentials[0].StablePlaceholder = true
	p.Annotations = map[string]string{
		credentialAnnotation("access_token", "kind"):             "kubernetes_token_refresh",
		credentialAnnotation("access_token", "api_server"):       "https://api.example.com:6443",
		credentialAnnotation("access_token", "username"):         "directory-user",
		credentialAnnotation("access_token", "password_ref"):     "hcv:secret/data/directory#password",
		credentialAnnotation("access_token", "access_token_ref"): "bridge:access_token",
	}
	p.Endpoints = []*sandbox.NetworkEndpoint{{Host: "api.example.com", Port: 6443}}
	p.Credentials[0].Refresh.TokenUrl = loginURL
	return p
}

func TestKubernetesLoginRefresh(t *testing.T) {
	const api = "https://api.example.com:6443"
	const locator = "bridge:access_token"
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		n := calls.Add(1)
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 3 || body["username"] != "directory-user" || body["apiServer"] != api || body["password"] != fmt.Sprintf("sensitive-%d", min(int(n), 2)) {
			t.Error("unexpected request or stale password")
		}
		if n > 2 {
			http.Error(w, "sensitive-upstream", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"access_token":"sensitive-token-%d","expires_in":300}`, n)
	}))
	defer server.Close()
	p := loginProfile(server.URL)
	p.Annotations[credentialAnnotation("access_token", "api_server_field")] = "apiServer"
	p.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
	g := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("1", "app")}, profile: p}
	reader := &fakeControllerReader{values: []string{"sensitive-1", "sensitive-1", "sensitive-2"}}
	var logs bytes.Buffer
	c, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: g}}, reader, nil, slog.New(slog.NewTextHandler(&logs, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	c.ConfigureRefresh(false, true)
	now := time.Now().UTC()
	c.now = func() time.Time { return now }
	c.tokens.SetNowForTest(c.now)
	c.reconcileWorkspace(t.Context(), c.workspaces[0])
	owner := tokenregistry.Owner{Workspace: "team-a", ProviderID: "1", Provider: "app", CredentialKey: "ACCESS_TOKEN"}
	check := func(want string) {
		t.Helper()
		got, ok, err := c.tokens.Lookup(t.Context(), owner, locator)
		if err != nil || !ok || got.Token != want || !got.ExpiresAt.Equal(g.expiries[len(g.expiries)-1]) {
			t.Fatalf("unexpected token or publication: matched=%v err=%v", ok, err)
		}
	}
	check("sensitive-token-1")
	if delay := c.nextWorkDelay(now.Add(time.Hour), "team-a"); delay != time.Minute {
		t.Fatalf("next refresh = %v", delay)
	}
	now = now.Add(239 * time.Second)
	c.refreshKnownInstances(t.Context(), "team-a")
	if calls.Load() != 1 || reader.calls != 2 {
		t.Fatal("unchanged password should only trigger a fresh source check")
	}
	now = now.Add(time.Second)
	c.refreshKnownInstances(t.Context(), "team-a")
	check("sensitive-token-2")
	if calls.Load() != 2 || reader.calls != 3 || len(g.expiries) != 2 {
		t.Fatal("expected one re-login and publication at lead boundary")
	}
	now = now.Add(4 * time.Minute)
	c.refreshKnownInstances(t.Context(), "team-a")
	check("sensitive-token-2")
	now = now.Add(time.Minute)
	if v, matched, err := c.tokens.Lookup(t.Context(), owner, locator); !matched || err == nil || v.Token != "" {
		t.Fatal("served expired token during outage")
	}
	if strings.Contains(logs.String(), "sensitive-") || strings.Contains(logs.String(), "directory-user") {
		t.Fatal("login data in logs")
	}
	if got, _ := parseContracts(p, true, false); len(got) != 0 {
		t.Fatal("JWT-only controller accepted Kubernetes login")
	}
	if got, _ := parseContracts(testProfile(), false, true); len(got) != 0 {
		t.Fatal("unexpected JWT activation")
	}
	p.Credentials[0].Refresh.RefreshBefore = durationpb.New(-time.Second)
	if _, err := kubernetesContract(p); err == nil {
		t.Fatal("invalid refresh deadline")
	}
	p.Credentials[0].Refresh.RefreshBefore = nil
	p.Endpoints[0].Host = "other.example.com"
	c.reconcileWorkspace(t.Context(), c.workspaces[0])
	if _, ok, _ := c.tokens.Lookup(t.Context(), owner, locator); ok {
		t.Fatal("binding survived endpoint change")
	}
}

func TestKubernetesRefreshWhileDeliveryPending(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"token":"fixture-%d","expires_in":4}`, calls.Add(1))
	}))
	defer server.Close()
	p := loginProfile(server.URL)
	p.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
	p.Credentials[0].Refresh.RefreshBefore = durationpb.New(time.Second)
	g := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("1", "app")}, profile: p, noDeliveryAlways: true}
	reader := &fakeControllerReader{values: []string{"fixture"}}
	c, err := NewControllerWithGateway(g, reader, "vault", nil, nil, tokenregistry.New())
	if err != nil {
		t.Fatal(err)
	}
	c.ConfigureRefresh(false, true)
	now := time.Now()
	c.now = func() time.Time { return now }
	c.tokens.SetNowForTest(c.now)
	c.retryJitter = func(d time.Duration) time.Duration { return d + d/2 }
	if err := c.reconcileAllWorkspaces(t.Context()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(1500 * time.Millisecond)
	c.refreshKnownInstances(t.Context(), "")
	if len(g.events) != 2 || reader.calls != 1 || calls.Load() != 1 {
		t.Fatal("delivery retry must reuse the live token")
	}
	if delay := c.nextWorkDelay(now.Add(time.Minute), ""); delay != 1500*time.Millisecond {
		t.Fatalf("delivery backoff postponed the refresh deadline: %v", delay)
	}
	g.noDeliveryAlways = false
	now = now.Add(1500 * time.Millisecond)
	c.refreshKnownInstances(t.Context(), "")
	if reader.calls != 2 || calls.Load() != 2 || len(g.expiries) != 1 || !g.expiries[0].Equal(now.Add(4*time.Second)) {
		t.Fatal("pending delivery did not publish the refreshed token")
	}
}

func TestLoginResponse(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, body := range []string{
		`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"abc","expirationTimestamp":"2030-01-01T00:01:00Z"}}`,
		`{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"abc","expirationTimestamp":"2030-01-01T00:01:00Z"}}`,
		`{"token":"abc","expires_at":"2030-01-01T00:01:00Z","expires_in":120}`,
		`{"token":"abc","expirationTimestamp":"2030-01-01T00:01:00Z"}`,
		`{"access_token":"abc","expires_in":60}`,
	} {
		got, err := parseLoginResponse([]byte(body), now, now.Add(time.Second))
		if err != nil || got.AccessToken != "abc" || !got.ExpiresAt.Equal(now.Add(time.Minute)) {
			t.Errorf("invalid result for %s: %v", body, err)
		}
	}
	for _, body := range []string{
		`{"token":"abc"}`, `{"token":"abc","expires_in":-1}`, `{"token":"abc","expires_in":9999999999999}`,
		`{"token":"abc","expires_at":"2029-12-31T23:59:59Z"}`, `{"token":"abc","expires_in":1}`,
		`{"token":"a\nb","expires_in":120}`, `{"token":"abc","access_token":"other","expires_in":60}`,
		`{"kind":"ExecCredential","status":{"token":"abc","expirationTimestamp":"2030-01-01T00:01:00Z"}}`,
		`{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1","status":{"token":"abc"}}`,
	} {
		if _, err := parseLoginResponse([]byte(body), now, now.Add(time.Second)); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestLoginProfileValidation(t *testing.T) {
	const url = "https://login.example.com/token"
	p := loginProfile(url)
	contracts, rejected := ParseContracts(p)
	if len(contracts) != 1 || len(rejected) != 0 {
		t.Fatalf("unexpected errors: %v", rejected)
	}
	p.Credentials[0].StablePlaceholder = false
	if _, err := kubernetesContract(p); err == nil {
		t.Fatal("accepted a credential without a stable placeholder")
	}
	l := contracts[0].KubernetesLogin
	if l.InsecureSkipVerify || l.Timeout != 5*time.Second || l.APIServerField != "audience" || l.LoginURL != url {
		t.Fatal("incorrect login defaults")
	}
	for _, tc := range [][2]string{
		{"access_token_ref", ""},
		{"username", ""}, {"password", "sensitive-inline"}, {"password_ref", "sensitive-inline"}, {"password_ref", "hcv:secret/data/team#base64(password)"},
		{"api_server", "https://api.example.com:6443/path"},
		{"api_server", "https://api.example.com:99999"}, {"api_server_field", "password"},
		{"insecure_skip_verify", "sometimes"}, {"token_timeout", "-1s"}, {"token_timeout", "31s"},
	} {
		p := loginProfile(url)
		p.Annotations[credentialAnnotation("access_token", tc[0])] = tc[1]
		if valid, rejected := ParseContracts(p); len(valid) != 0 || len(rejected) != 1 || strings.Contains(rejected[0].Error(), "sensitive-inline") {
			t.Errorf("accepted or leaked %s", tc[0])
		}
	}
	for _, raw := range []string{"", "http://example.com", "https://user:pw@example.com", "https://example.com?secret", "https://example.com#fragment"} {
		if valid, rejected := ParseContracts(loginProfile(raw)); len(valid) != 0 || len(rejected) != 1 {
			t.Error("invalid login destination accepted")
		}
	}
}

func TestDiscoverAndReplaceKubernetesProfiles(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid login request")
		}
		if body["password"] != "password-fixture" {
			t.Error("unexpected password")
		}
		fmt.Fprintf(w, `{"token":%q,"expires_in":3600}`, body["username"]+strings.TrimSuffix(r.URL.Path, "/"))
	}))
	defer server.Close()
	profile := func(id, host, user string) *openshell.ProviderProfile {
		p := loginProfile(server.URL)
		p.Id = id
		p.Endpoints[0].Host = host
		p.Annotations[credentialAnnotation("access_token", "username")] = user
		p.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
		p.Annotations[credentialAnnotation("access_token", "api_server")] = "https://" + host + ":6443"
		return p
	}
	g := &fakeControllerGateway{profiles: map[string]*openshell.ProviderProfile{}}
	reader := &fakeControllerReader{values: []string{"password-fixture"}}
	c, err := NewControllerWithGateway(g, reader, "vault", nil, nil, tokenregistry.New())
	if err != nil {
		t.Fatal(err)
	}
	c.ConfigureRefresh(true, true)
	reconcile := func() {
		t.Helper()
		if err := c.reconcileAllWorkspaces(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	lookup := func(id string, want string) {
		t.Helper()
		owner := tokenregistry.Owner{Workspace: "team-a", ProviderID: id, Provider: id, CredentialKey: "ACCESS_TOKEN"}
		token, ok, err := c.tokens.Lookup(t.Context(), owner, "bridge:access_token")
		if ok != (want != "") || token.Token != want || err != nil {
			t.Fatalf("unexpected binding for %s: matched=%v err=%v", id, ok, err)
		}
	}
	reconcile()
	g.profiles["first"] = profile("first", "first.example.com", "reader-a")
	g.providers = []*datamodel.Provider{testProviderType("one", "one", "first")}
	reconcile()
	lookup("one", "reader-a")
	g.profiles["second"] = profile("second", "second.example.com", "reader-b")
	g.providers = append(g.providers, testProviderType("two", "two", "second"))
	reconcile()
	lookup("one", "reader-a")
	lookup("two", "reader-b")
	g.profiles["first"] = profile("first", "first.example.com", "replacement")
	reconcile()
	lookup("one", "replacement")
	lookup("two", "reader-b")
	if requests.Load() != 3 {
		t.Fatal("unmodified profiles must keep their warm token")
	}
	g.profiles["first"].Credentials[0].Refresh.TokenUrl = server.URL + "/new-login"
	g.providers = g.providers[:1]
	reconcile()
	lookup("two", "")
	lookup("one", "replacement/new-login")
	if requests.Load() != 4 {
		t.Fatal("changing only refresh.token_url must trigger a new login")
	}
}

func TestLoginTLSAndRedirects(t *testing.T) {
	var reached atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Store(true) }))
	defer target.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	m := kubernetesMinter{login: config.KubernetesLogin{LoginURL: server.URL, APIServerField: "audience", Timeout: time.Second}, now: time.Now}
	if _, err := m.Mint(t.Context(), "fixture"); err == nil || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("expected TLS rejection: %v", err)
	}
	m.login.InsecureSkipVerify = true
	if _, err := m.Mint(t.Context(), "fixture"); err == nil || reached.Load() {
		t.Fatal("login followed redirect")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := m.Mint(ctx, "fixture"); err == nil {
		t.Fatal("ignored canceled context")
	}
}
