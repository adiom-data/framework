package browserauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adiom-data/framework/auth"
	"github.com/adiom-data/framework/auth/tokenissuer"
	"golang.org/x/oauth2"
)

type browserTestTransport func(*http.Request) (*http.Response, error)

func (f browserTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trackingBrowserTestTransport struct {
	browserTestTransport
	tracking bool
}

func (t trackingBrowserTestTransport) SupportsRefreshGrantTracking() bool { return t.tracking }

type legacyBrowserTestTransport struct {
	browserTestTransport
	canceled chan *http.Request
}

func (t legacyBrowserTestTransport) CancelRequest(r *http.Request) { t.canceled <- r }

func TestHTTPClientAcrossLoginAndRefresh(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		explicitClient bool
		authStyle      oauth2.AuthStyle
	}{
		{name: "public context client"},
		{name: "confidential configured client", explicitClient: true},
		{name: "explicit auth style", authStyle: oauth2.AuthStyleInHeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			explicit := tc.explicitClient
			key, err := tokenissuer.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := tokenissuer.New(tokenissuer.Config{Issuer: "https://idp.example", Audience: "client", ActiveKeyID: "key",
				Keys: []tokenissuer.SigningKey{{KeyID: "key", PrivateKey: key}}})
			if err != nil {
				t.Fatal(err)
			}
			token, _, err := issuer.Mint(context.Background(), auth.Identity{Subject: "user", Claims: map[string]any{"metadata": map[string]any{"connection_id": "idp-value"}}})
			if err != nil {
				t.Fatal(err)
			}
			type operationKey struct{}
			grants := []string{}
			keysFetched := false
			client := &http.Client{Transport: browserTestTransport(func(r *http.Request) (*http.Response, error) {
				var body any
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					metadata := map[string]any{"issuer": "https://idp.example", "authorization_endpoint": "https://idp.example/login",
						"token_endpoint": "https://idp.example/token", "jwks_uri": "https://idp.example/keys", "id_token_signing_alg_values_supported": []string{"EdDSA"}}
					if explicit {
						metadata["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"}
					} else {
						metadata["token_endpoint_auth_methods_supported"] = []string{"none"}
					}
					body = metadata
				case "/keys":
					keysFetched = true
					body = issuer.JWKS()
				case "/token":
					if r.Context().Value(operationKey{}) != "preserved" {
						t.Fatal("operation context values lost")
					}
					if _, ok := r.Context().Deadline(); !ok {
						t.Fatal("operation deadline lost")
					}
					if err := r.Context().Err(); err != nil {
						return nil, err
					}
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					if tc.authStyle == oauth2.AuthStyleInHeader {
						if clientID, _, ok := r.BasicAuth(); !ok || clientID != "client" {
							t.Fatal("token request ignored the configured authentication style")
						}
					} else if r.Form.Get("client_id") != "client" || r.Header.Get("Authorization") != "" {
						t.Fatal("token request did not send the client ID in the form")
					}
					if explicit && r.Form.Get("client_secret") != "test-secret" {
						t.Fatal("confidential client did not use the advertised authentication style")
					}
					if !explicit && r.Form.Has("client_secret") {
						t.Fatal("public client sent a client secret")
					}
					grant := r.Form.Get("grant_type")
					grants = append(grants, grant)
					if grant == "authorization_code" && r.Form.Get("code_verifier") != "verifier" {
						t.Fatal("PKCE verifier lost")
					}
					if grant == "refresh_token" && r.Form.Get("refresh_token") != "refresh" {
						t.Fatal("refresh token lost")
					}
					body = map[string]any{"access_token": "upstream", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "refresh", "id_token": token}
				default:
					t.Fatalf("unexpected provider URL: %s", r.URL)
					return nil, errors.New("unexpected URL")
				}
				encoded, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(encoded)))}, nil
			})}
			cfg := Config{
				Issuer: "https://idp.example", ClientID: "client", RedirectURL: "https://app.example/auth/callback",
				TokenEndpointAuthStyle: tc.authStyle, StateStore: fixedStateStore{},
			}
			constructorCtx := context.Background()
			operationCtx := context.WithValue(context.Background(), operationKey{}, "preserved")
			if explicit {
				cfg.HTTPClient = client
				cfg.ClientSecret = "test-secret"
				other := &http.Client{Transport: browserTestTransport(func(*http.Request) (*http.Response, error) {
					t.Fatal("context client overrode configured client")
					return nil, errors.New("wrong client")
				})}
				operationCtx = context.WithValue(operationCtx, oauth2.HTTPClient, other)
			} else {
				constructorCtx = context.WithValue(constructorCtx, oauth2.HTTPClient, client)
				operationCtx = context.WithValue(operationCtx, oauth2.HTTPClient, client)
			}
			operationCtx, cancel := context.WithTimeout(operationCtx, time.Minute)
			defer cancel()
			b, err := New(constructorCtx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			store := &completionTestStore{memorySessionStore: memorySessionStore{}}
			handler := b.Handler(HandlerConfig{Store: store, BasePath: "/auth", BeforeCreate: func(_ *http.Request, _ Tokens, session *Session) error {
				session.Metadata = map[string]string{"connection_id": "trusted"}
				return nil
			}})
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/callback?state=state&code=code", nil).WithContext(operationCtx))
			if rec.Code != http.StatusFound {
				t.Fatalf("callback: %d %s", rec.Code, rec.Body.String())
			}
			session, err := b.RefreshSession(operationCtx, store.memorySessionStore["created-session"])
			if err != nil {
				t.Fatal(err)
			}
			if session.Subject != "user" || session.Metadata["connection_id"] != "trusted" || session.Claims["metadata"].(map[string]any)["connection_id"] != "idp-value" {
				t.Fatalf("refresh lost or confused metadata: %+v", session)
			}
			if len(grants) != 2 || grants[0] != "authorization_code" || grants[1] != "refresh_token" || !keysFetched {
				t.Fatalf("provider operations: %v keys=%v", grants, keysFetched)
			}
			cancel()
			if _, err := b.RefreshSession(operationCtx, session); !errors.Is(err, context.Canceled) || errors.Is(err, ErrRefreshOutcomeUnknown) {
				t.Fatalf("refresh canceled before redemption returned an unexpected error: %v", err)
			}
		})
	}
}

func TestBrowserRefreshRemembersFormAuthentication(t *testing.T) {
	t.Parallel()

	basicRequests, formRequests := 0, 0
	client := &http.Client{Transport: browserTestTransport(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, `{"access_token":"access","refresh_token":"rotated"}`
		if _, _, ok := r.BasicAuth(); ok {
			basicRequests++
			status, body = http.StatusUnauthorized, `{"error":"invalid_client"}`
		} else {
			formRequests++
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("client_id") != "client" || r.Form.Get("client_secret") != "secret" {
				t.Fatal("refresh request is missing form credentials")
			}
		}
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})}
	b := &BrowserAuth{httpClient: client, oauth2: oauth2.Config{
		ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{TokenURL: "https://provider.example/token"},
	}}
	for _, refreshToken := range []string{"first-session", "second-session"} {
		session, err := b.RefreshSession(context.Background(), Session{RefreshToken: refreshToken})
		if err != nil || session.RefreshToken != "rotated" {
			t.Fatalf("refresh did not return rotated token: %v", err)
		}
	}
	if basicRequests != 1 || formRequests != 2 {
		t.Fatalf("refresh requests basic=%d form=%d, want basic=1 form=2", basicRequests, formRequests)
	}
}

func TestBrowserRefreshCertificateFailurePreservesSession(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"access","refresh_token":"rotated"}`)
	}))
	defer server.Close()

	untrusted := http.DefaultTransport.(*http.Transport).Clone()
	untrusted.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	defer untrusted.CloseIdleConnections()
	b := &BrowserAuth{
		httpClient: &http.Client{Transport: untrusted},
		oauth2: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{
			TokenURL: server.URL, AuthStyle: oauth2.AuthStyleInParams,
		}},
	}
	endpoint := securityTokenEndpoint(t)
	store := endpoint.Store.(memorySessionStore)
	session := store["session"]
	session.RefreshToken = "original"
	store[session.ID] = session
	endpoint.Store = testSessionUpdateStore{store}
	endpoint.Refresher = b

	request := securitySessionRequest(http.MethodPost, "/auth/token")
	_, err := endpoint.ResolveSession(request)
	var certErr *tls.CertificateVerificationError
	if !errors.As(err, &certErr) || errors.Is(err, ErrRefreshOutcomeUnknown) || TokenErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("refresh error=%v want a certificate verification failure and HTTP 503", err)
	}
	if saved := store[session.ID]; !saved.RevokedAt.IsZero() || saved.RefreshToken != session.RefreshToken {
		t.Fatal("certificate failure changed the session")
	}

	b.httpClient = server.Client()
	refreshed, err := endpoint.ResolveSession(request)
	if err != nil || refreshed.RefreshToken != "rotated" {
		t.Fatalf("expected refresh to succeed after repairing provider trust: %v", err)
	}
}

func TestBrowserRefreshConnectionQueueTimeoutPreservesSession(t *testing.T) {
	t.Parallel()
	for _, useClientTimeout := range []bool{false, true} {
		name := "request deadline"
		if useClientTimeout {
			name = "HTTP client timeout"
		}
		t.Run(name, func(t *testing.T) {
			holdStarted, releaseHold, holdDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/hold" {
					close(holdStarted)
					select {
					case <-releaseHold:
					case <-r.Context().Done():
					}
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"access","refresh_token":"rotated"}`)
			}))
			defer server.Close()
			transport := &http.Transport{MaxConnsPerHost: 1}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			const timeout = 250 * time.Millisecond
			if useClientTimeout {
				client.Timeout = timeout
			}
			holdCtx, cancelHold := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelHold()
			hold, err := http.NewRequestWithContext(holdCtx, http.MethodGet, server.URL+"/hold", nil)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				resp, err := (&http.Client{Transport: transport}).Do(hold)
				if err == nil {
					err = resp.Body.Close()
				}
				holdDone <- err
			}()
			select {
			case <-holdStarted:
			case err := <-holdDone:
				t.Fatalf("request did not occupy the transport connection: %v", err)
			}

			endpoint := securityTokenEndpoint(t)
			store := endpoint.Store.(memorySessionStore)
			session := store["session"]
			session.RefreshToken = "original"
			store[session.ID] = session
			endpoint.Store = testSessionUpdateStore{store}
			endpoint.Refresher = &BrowserAuth{
				httpClient: client,
				oauth2: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{
					TokenURL: server.URL + "/token", AuthStyle: oauth2.AuthStyleInParams,
				}},
			}

			request := securitySessionRequest(http.MethodPost, "/auth/token")
			waiting := false
			ctx := httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
				GetConn: func(string) { waiting = true },
			})
			if !useClientTimeout {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}
			_, err = endpoint.ResolveSession(request.WithContext(ctx))
			if !waiting || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrRefreshOutcomeUnknown) || TokenErrorStatus(err) != http.StatusServiceUnavailable {
				t.Fatalf("refresh error=%v want timeout while acquiring a connection and HTTP 503", err)
			}
			if saved := store[session.ID]; !saved.RevokedAt.IsZero() || saved.RefreshToken != session.RefreshToken {
				t.Fatal("connection queue timeout changed the session")
			}

			close(releaseHold)
			if err := <-holdDone; err != nil {
				t.Fatal(err)
			}
			refreshed, err := endpoint.ResolveSession(request)
			if err != nil || refreshed.RefreshToken != "rotated" {
				t.Fatalf("expected refresh to succeed once a connection was available: %v", err)
			}
		})
	}
}

func TestBrowserRefreshWrappedTransportHandshakeTimeout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		tracking bool
	}{
		{name: "conservative by default"},
		{name: "tracking opted in", tracking: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Establish the connection and leave its peer idle during TLS.
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()
			base := &http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return conn, nil
				},
				TLSHandshakeTimeout: 50 * time.Millisecond,
			}
			defer base.CloseIdleConnections()
			calls := 0
			client := &http.Client{Transport: trackingBrowserTestTransport{
				browserTestTransport: func(req *http.Request) (*http.Response, error) {
					calls++
					if req.URL.Host != "provider.example" {
						return nil, errors.New("unexpected provider URL")
					}
					return base.RoundTrip(req)
				},
				tracking: tc.tracking,
			}}

			endpoint := securityTokenEndpoint(t)
			store := endpoint.Store.(memorySessionStore)
			session := store["session"]
			session.RefreshToken = "original"
			store[session.ID] = session
			endpoint.Store = testSessionUpdateStore{store}
			endpoint.Refresher = &BrowserAuth{
				httpClient: client,
				oauth2: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{
					TokenURL: "https://provider.example/token", AuthStyle: oauth2.AuthStyleInParams,
				}},
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			request := securitySessionRequest(http.MethodPost, "/auth/token").WithContext(ctx)
			_, err := endpoint.ResolveSession(request)
			var timeout net.Error
			if calls != 1 || ctx.Err() != nil || !errors.As(err, &timeout) || !timeout.Timeout() || TokenErrorStatus(err) != http.StatusServiceUnavailable {
				t.Fatalf("refresh error=%v calls=%d want TLS handshake timeout and HTTP 503", err, calls)
			}
			wantRevoked := !tc.tracking
			if unknown := errors.Is(err, ErrRefreshOutcomeUnknown); unknown != wantRevoked {
				t.Fatalf("unknown outcome=%t want %t", unknown, wantRevoked)
			}
			saved := store[session.ID]
			if revoked := !saved.RevokedAt.IsZero(); revoked != wantRevoked || saved.RefreshToken != session.RefreshToken {
				t.Fatalf("unexpected stored refresh state, revoked=%t want %t", revoked, wantRevoked)
			}
		})
	}
}

func TestBrowserRefreshInterruptedAfterSendingGrantRevokesSession(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		useClientTimeout bool
		wrappedTransport bool
	}{
		{name: "request cancellation"},
		{name: "HTTP client timeout", useClientTimeout: true},
		{name: "request cancellation with tracking wrapper", wrappedTransport: true},
		{name: "HTTP client timeout with tracking wrapper", useClientTimeout: true, wrappedTransport: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			grantReceived := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ParseForm() != nil || r.PostForm.Get("refresh_token") != "original" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				close(grantReceived)
				if !tc.useClientTimeout {
					cancel()
				}
				<-r.Context().Done()
			}))
			defer server.Close()

			client := server.Client()
			if tc.wrappedTransport {
				client = &http.Client{Transport: trackingBrowserTestTransport{
					browserTestTransport: client.Transport.RoundTrip,
					tracking:             true,
				}}
			}
			var wantErr error = context.Canceled
			if tc.useClientTimeout {
				client.Timeout = 500 * time.Millisecond
				wantErr = context.DeadlineExceeded
			}

			endpoint := securityTokenEndpoint(t)
			store := endpoint.Store.(memorySessionStore)
			session := store["session"]
			session.RefreshToken = "original"
			store[session.ID] = session
			endpoint.Store = testSessionUpdateStore{store}
			endpoint.Refresher = &BrowserAuth{
				httpClient: client,
				oauth2: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{
					TokenURL: server.URL, AuthStyle: oauth2.AuthStyleInParams,
				}},
			}

			request := securitySessionRequest(http.MethodPost, "/auth/token").WithContext(ctx)
			_, err := endpoint.ResolveSession(request)
			select {
			case <-grantReceived:
			default:
				t.Fatal("provider did not receive the refresh grant")
			}
			if !errors.Is(err, wantErr) || !errors.Is(err, ErrRefreshOutcomeUnknown) || TokenErrorStatus(err) != http.StatusServiceUnavailable {
				t.Fatalf("refresh error=%v want unknown outcome after sending grant and HTTP 503", err)
			}
			if saved := store[session.ID]; saved.RevokedAt.IsZero() || saved.RefreshToken != session.RefreshToken {
				t.Fatal("uncertain upstream refresh did not revoke the stored session")
			}
		})
	}
}

func TestBrowserRefreshTruncatedResponse(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		status          int
		wantStatus      int
		authStyle       oauth2.AuthStyle
		customTransport bool
		wantRevoked     bool
	}{
		{
			name: "rate limited", status: http.StatusTooManyRequests, wantStatus: http.StatusServiceUnavailable,
			authStyle: oauth2.AuthStyleInParams,
		},
		{
			name: "rate limited with custom transport", status: http.StatusTooManyRequests, wantStatus: http.StatusServiceUnavailable,
			authStyle: oauth2.AuthStyleInParams, customTransport: true,
		},
		{
			name: "unauthorized with auto detection", status: http.StatusUnauthorized, wantStatus: http.StatusInternalServerError,
			authStyle: oauth2.AuthStyleAutoDetect,
		},
		{
			name: "successful grant", status: http.StatusOK, wantStatus: http.StatusServiceUnavailable,
			authStyle: oauth2.AuthStyleInParams, wantRevoked: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.ParseForm() != nil || r.PostForm.Get("refresh_token") != "original" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", "64")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"`)
			}))
			defer server.Close()
			client := server.Client()
			if tc.customTransport {
				client = &http.Client{Transport: browserTestTransport(client.Transport.RoundTrip)}
			}

			endpoint := securityTokenEndpoint(t)
			store := endpoint.Store.(memorySessionStore)
			session := store["session"]
			session.RefreshToken = "original"
			store[session.ID] = session
			endpoint.Store = testSessionUpdateStore{store}
			endpoint.Refresher = &BrowserAuth{
				httpClient: client,
				oauth2: oauth2.Config{ClientID: "client", ClientSecret: "secret", Endpoint: oauth2.Endpoint{
					TokenURL: server.URL, AuthStyle: tc.authStyle,
				}},
			}

			_, err := endpoint.ResolveSession(securitySessionRequest(http.MethodPost, "/auth/token"))
			if got := requests.Load(); got != 1 {
				t.Fatalf("provider received %d requests, want 1", got)
			}
			if gotStatus, unknown := TokenErrorStatus(err), errors.Is(err, ErrRefreshOutcomeUnknown); unknown != tc.wantRevoked || gotStatus != tc.wantStatus {
				t.Fatalf("refresh error=%v HTTP %d unknown=%t, want HTTP %d and unknown=%t", err, gotStatus, unknown, tc.wantStatus, tc.wantRevoked)
			}
			saved := store[session.ID]
			revoked := !saved.RevokedAt.IsZero()
			if saved.RefreshToken != session.RefreshToken || revoked != tc.wantRevoked {
				t.Fatalf("unexpected stored token or revocation, want revoked=%t", tc.wantRevoked)
			}
		})
	}
}

func TestBrowserRefreshPreservesLegacyTransportCancellation(t *testing.T) {
	t.Parallel()
	canceled := make(chan *http.Request, 1)
	transport := legacyBrowserTestTransport{
		canceled: canceled,
		browserTestTransport: func(req *http.Request) (*http.Response, error) {
			select {
			case got := <-canceled:
				if got != req {
					t.Error("canceled request differs from the request sent to the transport")
				}
				return nil, context.Canceled
			case <-time.After(2 * time.Second):
				t.Error("client timeout did not cancel the legacy transport")
				return nil, errors.New("missing transport cancellation")
			}
		},
	}
	refresher := &BrowserAuth{
		httpClient: &http.Client{Transport: transport, Timeout: 50 * time.Millisecond},
		oauth2: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{
			TokenURL: "https://provider.example/token", AuthStyle: oauth2.AuthStyleInParams,
		}},
	}
	_, err := refresher.RefreshSession(context.Background(), Session{RefreshToken: "original"})
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrRefreshOutcomeUnknown) {
		t.Fatalf("refresh error=%v want client deadline and unknown outcome", err)
	}
}
