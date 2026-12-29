package config

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
)

// KubernetesLogin is parsed from a single Gateway Profile credential. It is
// never part of the deployment YAML.
type KubernetesLogin struct {
	LoginURL           string
	APIServer          string
	APIServerField     string
	Username           string
	PasswordRef        string
	InsecureSkipVerify bool
	Timeout            time.Duration
}

func (l KubernetesLogin) Validate() error {
	if !validIdentity(l.Username) {
		return errors.New("invalid Kubernetes login username")
	}
	if _, err := hcv.ParseReference(l.PasswordRef); err != nil {
		return errors.New("password_ref must be a plain HCV password field")
	}
	if !loginURL(l.LoginURL, false) || !loginURL(l.APIServer, true) {
		return errors.New("invalid HTTPS refresh.token_url or api_server")
	}
	switch l.APIServerField {
	case "audience", "apiServer", "api_server", "server":
	default:
		return errors.New("invalid api_server_field")
	}
	if l.Timeout < 100*time.Millisecond || l.Timeout > 30*time.Second {
		return errors.New("token_timeout must be between 100ms and 30s")
	}
	return nil
}

func loginURL(raw string, authority bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !validHost(u.Hostname()) || u.User != nil || u.RawPath != "" || strings.ContainsAny(raw, "?# \t\r\n") || strings.HasSuffix(u.Host, ":") || (authority && u.Path != "" && u.Path != "/") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		return err == nil && port > 0 && port <= 65535
	}
	return true
}
