package privatejwt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
)

const KindKubernetesTokenRefresh = "kubernetes_token_refresh"

// ConfigureRefresh selects the enabled Profile kinds before discovery starts.
// Existing callers that do not opt in retain private-key JWT only.
func (c *Controller) ConfigureRefresh(enableJWT, enableKubernetes bool) {
	c.disableJWT = !enableJWT
	c.enableKubernetes = enableKubernetes
}

func (c *Controller) controllerLabel() string {
	if c.disableJWT {
		return KindKubernetesTokenRefresh
	}
	if c.enableKubernetes {
		return "external_refresh"
	}
	return "private_key_jwt"
}

func (c Contract) label() string {
	if c.KubernetesLogin != nil {
		return KindKubernetesTokenRefresh
	}
	return "private_key_jwt"
}

func (c *Controller) readSource(ctx context.Context, workspace string, state instance) (string, error) {
	if login := state.contract.KubernetesLogin; login != nil {
		return c.reader.Read(ctx, workspace, "vault", login.PasswordRef)
	}
	return c.reader.Read(ctx, workspace, state.registration.SourceMode, state.registration.PrivateKeyRef)
}

func kubernetesContract(p *openshell.ProviderProfile) (Contract, error) {
	if len(p.GetCredentials()) != 1 || len(p.GetEndpoints()) != 1 {
		return Contract{}, errors.New("a Kubernetes profile requires one credential and one endpoint")
	}
	cred := p.GetCredentials()[0]
	name := cred.GetName()
	refresh := cred.GetRefresh()
	if name == "" || len(name) > 256 || strings.ContainsAny(name, " .") || strings.ContainsFunc(name, unicode.IsControl) ||
		p.GetAnnotations()[credentialAnnotation(name, "kind")] != KindKubernetesTokenRefresh ||
		refresh.GetStrategy() != openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL ||
		cred.GetTokenGrant() != nil || len(refresh.GetAdditionalOutputs()) != 0 {
		return Contract{}, errors.New("invalid Kubernetes external refresh contract")
	}
	get := func(field string) string { return p.GetAnnotations()[credentialAnnotation(name, field)] }
	if _, ok := p.GetAnnotations()[credentialAnnotation(name, "password")]; ok {
		return Contract{}, errors.New("use password_ref instead of a plaintext password")
	}
	timeout, err := parseDuration(get("token_timeout"), DefaultTokenTimeout)
	if err != nil {
		return Contract{}, errors.New("invalid token_timeout")
	}
	insecure, err := parseBool(get("insecure_skip_verify"), false)
	if err != nil {
		return Contract{}, errors.New("invalid insecure_skip_verify")
	}
	l := config.KubernetesLogin{
		LoginURL: refresh.GetTokenUrl(), APIServer: get("api_server"), APIServerField: get("api_server_field"),
		Username: get("username"), PasswordRef: get("password_ref"), Timeout: timeout, InsecureSkipVerify: insecure,
	}
	if l.APIServerField == "" {
		l.APIServerField = "audience"
	}
	if err := l.Validate(); err != nil {
		return Contract{}, err
	}
	api, err := url.Parse(l.APIServer)
	if err != nil {
		return Contract{}, errors.New("invalid Kubernetes API server")
	}
	port := 443
	if api.Port() != "" {
		port, _ = strconv.Atoi(api.Port())
	}
	endpoint := p.GetEndpoints()[0]
	ports := endpoint.GetPorts()
	if len(ports) == 0 {
		ports = []uint32{endpoint.GetPort()}
	}
	if !strings.EqualFold(endpoint.GetHost(), api.Hostname()) || len(ports) != 1 || int(ports[0]) != port {
		return Contract{}, errors.New("the Kubernetes profile endpoint does not match apiServer")
	}
	if len(cred.GetEnvVars()) != 1 || strings.TrimSpace(cred.GetEnvVars()[0]) == "" || strings.ContainsFunc(cred.GetEnvVars()[0], unicode.IsControl) {
		return Contract{}, errors.New("a Kubernetes credential requires one env var")
	}
	lead := DefaultRefreshBefore
	if d := refresh.GetRefreshBefore(); d != nil {
		if !d.IsValid() || d.AsDuration() <= 0 {
			return Contract{}, errors.New("invalid Kubernetes refresh_before")
		}
		lead = d.AsDuration()
	}
	if !cred.GetStablePlaceholder() {
		return Contract{}, errors.New("stable_placeholder is required for live Kubernetes token rotation")
	}
	ref, hasRef := p.GetAnnotations()[credentialAnnotation(name, "access_token_ref")]
	output, err := tokenReference(ref)
	if !hasRef || err != nil {
		return Contract{}, errors.New("invalid access_token_ref")
	}
	contract := Contract{
		KubernetesLogin: &l, ProfileID: p.GetId(), CredentialName: name, CredentialKey: cred.GetEnvVars()[0], EnvVars: cred.GetEnvVars(),
		SourceMode: "vault", AccessTokenRef: output,
		TokenEndpoint: l.LoginURL, RefreshBefore: lead, TokenTimeout: l.Timeout, InsecureSkipVerify: l.InsecureSkipVerify,
	}
	data, _ := json.Marshal(contract)
	digest := sha256.Sum256(data)
	contract.Fingerprint = hex.EncodeToString(digest[:])
	return contract, nil
}

type kubernetesMinter struct {
	login config.KubernetesLogin
	now   func() time.Time
}

func (m kubernetesMinter) Mint(ctx context.Context, password string) (Token, error) {
	if password == "" {
		return Token{}, errors.New("missing Kubernetes login password")
	}
	l := m.login
	payload, err := json.Marshal(map[string]string{"username": l.Username, "password": password, l.APIServerField: l.APIServer})
	if err != nil {
		return Token{}, errors.New("invalid Kubernetes login request")
	}
	ctx, cancel := context.WithTimeout(ctx, l.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.LoginURL, bytes.NewReader(payload))
	if err != nil {
		return Token{}, errors.New("invalid Kubernetes login URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := newTokenHTTPClient(nil, l.InsecureSkipVerify)
	defer client.CloseIdleConnections()
	start := m.now()
	data, err := sendTokenRequest(client, req)
	if err != nil {
		return Token{}, err
	}
	return parseLoginResponse(data, start, m.now())
}

func parseLoginResponse(data []byte, start, now time.Time) (Token, error) {
	invalid := &TokenEndpointError{Category: "invalid_response"}
	var r struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
		Status     *struct {
			Token  string    `json:"token"`
			Expiry time.Time `json:"expirationTimestamp"`
		} `json:"status"`
		Token               string     `json:"token"`
		AccessToken         string     `json:"access_token"`
		ExpiresIn           *int64     `json:"expires_in"`
		ExpiresAt           *time.Time `json:"expires_at"`
		ExpirationTimestamp *time.Time `json:"expirationTimestamp"`
	}
	if json.Unmarshal(data, &r) != nil {
		return Token{}, invalid
	}
	var t Token
	if r.Kind != "" || r.APIVersion != "" || r.Status != nil {
		validVersion := r.APIVersion == "client.authentication.k8s.io/v1" || r.APIVersion == "client.authentication.k8s.io/v1beta1"
		if r.Kind != "ExecCredential" || !validVersion || r.Status == nil || r.Token != "" || r.AccessToken != "" {
			return Token{}, invalid
		}
		t = Token{AccessToken: r.Status.Token, ExpiresAt: r.Status.Expiry}
	} else {
		if r.Token != "" && r.AccessToken != "" && r.Token != r.AccessToken {
			return Token{}, invalid
		}
		t.AccessToken = r.Token
		if t.AccessToken == "" {
			t.AccessToken = r.AccessToken
		}
		if r.ExpiresIn != nil {
			if *r.ExpiresIn <= 0 || *r.ExpiresIn > int64(maxTokenLifetime/time.Second) {
				return Token{}, invalid
			}
			t.ExpiresAt = start.Add(time.Duration(*r.ExpiresIn) * time.Second)
		}
		// Never extend a shorter deadline when the service supplies both forms.
		for _, expiry := range []*time.Time{r.ExpiresAt, r.ExpirationTimestamp} {
			if expiry != nil {
				if !expiry.After(now) {
					return Token{}, invalid
				}
				if t.ExpiresAt.IsZero() || expiry.Before(t.ExpiresAt) {
					t.ExpiresAt = *expiry
				}
			}
		}
	}
	if t.AccessToken == "" || strings.ContainsFunc(t.AccessToken, func(r rune) bool { return r < 33 || r > 126 }) || !t.ExpiresAt.After(now) || t.ExpiresAt.Sub(now) > maxTokenLifetime {
		return Token{}, invalid
	}
	return t, nil
}
