package privatejwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPMinterDisablesRedirects(t *testing.T) {
	keyPEM, _ := makeRSAKey(t)
	var finalCalls atomic.Int32
	final := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		finalCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "should-not-be-used", "expires_in": 60})
	}))
	defer final.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusFound)
	}))
	defer redirect.Close()
	cfg := Config{
		TokenEndpoint: redirect.URL,
		ClientID:      "client",
		AssertionTTL:  120 * time.Second,
		TokenTimeout:  5 * time.Second,
	}
	minter, err := NewHTTPMinter(cfg, redirect.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := minter.Mint(context.Background(), keyPEM); err == nil {
		t.Fatal("redirect unexpectedly succeeded")
	}
	if finalCalls.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func makeRSAKey(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), key
}

// Sanitized endpoint errors retain only safe context sentinels so callers can
// preserve cancellation status without retaining URL-bearing transport errors.
func TestHTTPMinterContextErrorsRemainClassifiable(t *testing.T) {
	keyPEM, _ := makeRSAKey(t)
	for _, deadline := range []bool{false, true} {
		name := "canceled"
		if deadline {
			name = "timeout"
		}
		t.Run(name, func(t *testing.T) {
			var ctx context.Context
			var cancel context.CancelFunc
			want := context.Canceled
			if deadline {
				ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				want = context.DeadlineExceeded
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			cancel()
			minter, err := NewHTTPMinter(Config{TokenEndpoint: "https://localhost:1/private-endpoint-canary", ClientID: "client", AssertionTTL: time.Minute, TokenTimeout: time.Second}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer minter.Close()
			_, err = minter.Mint(ctx, keyPEM)
			var classified *TokenEndpointError
			if !errors.Is(err, want) || !errors.As(err, &classified) || classified.Category != name {
				t.Fatal("sanitized HTTP error lost context classification")
			}
			if strings.Contains(err.Error(), "private-endpoint-canary") {
				t.Fatal("endpoint leaked in context error")
			}
		})
	}
}
