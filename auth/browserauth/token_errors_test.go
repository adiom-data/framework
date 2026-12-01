package browserauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adiom-data/framework/auth"
	"github.com/adiom-data/framework/auth/tokenissuer"
	"golang.org/x/oauth2"
)

func TestTokenErrorStatus(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"success", nil, 200},
		{"missing", errMissingSession, 401},
		{"invalid", ErrInvalidSession, 401},
		{"expired", errExpiredSession, 401},
		{"revoked", errRevokedSession, 401},
		{"permission", auth.ErrPermissionDenied, 403},
		{"token_permission", tokenissuer.ErrPermissionDenied, 403},
		{"unavailable", auth.ErrUnavailable, 503},
		{"unknown_refresh_outcome", ErrRefreshOutcomeUnknown, 503},
		{"deadline", context.DeadlineExceeded, 503},
		{"canceled", context.Canceled, 503},
		{"network", &net.DNSError{Err: "private resolver error", Name: "idp.example"}, 503},
		{"provider_unavailable", &oauth2.RetrieveError{Response: &http.Response{StatusCode: 503}}, 503},
		{"provider_rate_limit", &oauth2.RetrieveError{Response: &http.Response{StatusCode: 429}}, 503},
		{"provider_temporary_code", &oauth2.RetrieveError{ErrorCode: "temporarily_unavailable"}, 503},
		{"provider_server_code", &oauth2.RetrieveError{ErrorCode: "server_error"}, 503},
		{"provider_client_error", &oauth2.RetrieveError{ErrorCode: "invalid_client"}, 500},
		{"configuration", errNotConfigured, 500},
		{"unknown", errors.New("private failure"), 500},
		{"unavailable_over_invalid", errors.Join(ErrInvalidSession, auth.ErrUnavailable), 503},
		{"deadline_over_invalid", errors.Join(ErrInvalidSession, context.DeadlineExceeded), 503},
		{"network_over_invalid", errors.Join(ErrInvalidSession, &net.DNSError{Err: "private error"}), 503},
		{"provider_over_invalid", errors.Join(ErrInvalidSession, &oauth2.RetrieveError{Response: &http.Response{StatusCode: 503}}), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := TokenErrorStatus(tc.err); got != tc.want {
				t.Fatalf("status=%d want %d", got, tc.want)
			}
			if tc.want == http.StatusUnauthorized && !errors.Is(tc.err, ErrInvalidSession) {
				t.Fatal("session rejection does not match public marker")
			}
			if tc.err != nil && TokenErrorStatus(fmt.Errorf("application wrapper: %w", tc.err)) != tc.want {
				t.Fatal("wrapping changed classification")
			}
		})
	}
}

func TestMintSessionRejectionsMatchPublicMarker(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"missing", "expired", "revoked"} {
		t.Run(kind, func(t *testing.T) {
			e := securityTokenEndpoint(t)
			r := securitySessionRequest(http.MethodPost, "/auth/token")
			store := e.Store.(memorySessionStore)
			session := store["session"]
			switch kind {
			case "missing":
				r.Header.Del("Cookie")
			case "expired":
				session.ExpiresAt = time.Now().Add(-time.Minute)
			case "revoked":
				session.RevokedAt = time.Now()
			}
			store["session"] = session
			_, err := e.Mint(r)
			if !errors.Is(err, ErrInvalidSession) || TokenErrorStatus(err) != http.StatusUnauthorized {
				t.Fatalf("session error=%v status=%d", err, TokenErrorStatus(err))
			}
		})
	}
}

func TestTokenEndpointPreservesFailureCategories(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, stage string
		cause       error
		status      int
	}{
		{"unknown_session", "get", ErrInvalidSession, 401},
		{"database_failure", "get", errors.New("private database failure"), 500},
		{"database_unavailable", "get", errors.Join(auth.ErrUnavailable, errors.New("private database outage")), 503},
		{"database_network", "get", &net.DNSError{Err: "private database network failure"}, 503},
		{"refresh_rejected", "refresh", ErrInvalidSession, 401},
		{"refresh_invalid_grant", "refresh", &oauth2.RetrieveError{ErrorCode: "invalid_grant", Response: &http.Response{StatusCode: 400}}, 401},
		{"refresh_unknown", "refresh", errors.New("private refresh failure"), 500},
		{"refresh_unavailable", "refresh", auth.ErrUnavailable, 503},
		{"persist_unknown", "update", errors.New("private persistence failure"), 500},
		{"persist_timeout", "update", context.DeadlineExceeded, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := securityTokenEndpoint(t)
			store := &tokenErrorStore{memorySessionStore: e.Store.(memorySessionStore)}
			e.Store = testSessionUpdateStore{store}
			e.Refresher = refresherFunc(func(_ context.Context, session Session) (Session, error) {
				if tc.stage == "refresh" {
					return Session{}, tc.cause
				}
				return session, nil
			})
			if tc.stage == "get" {
				store.getErr = tc.cause
			}
			if tc.stage == "update" {
				store.updateErr = tc.cause
			}
			_, err := e.Mint(securitySessionRequest(http.MethodPost, "/auth/token"))
			if !errors.Is(err, tc.cause) || TokenErrorStatus(err) != tc.status {
				t.Fatalf("Mint error=%v status=%d want cause=%v status=%d", err, TokenErrorStatus(err), tc.cause, tc.status)
			}
			// A custom handler using the public helper and the built-in
			// handler must make the same decision without exposing causes.
			custom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, err := e.Mint(r)
				w.WriteHeader(TokenErrorStatus(err))
			})
			for _, handler := range []http.Handler{custom, e.Handler()} {
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, securitySessionRequest(http.MethodPost, "/auth/token"))
				if w.Code != tc.status || strings.Contains(w.Body.String(), "private") || len(w.Result().Cookies()) != 0 {
					t.Fatalf("response=%d cookies=%v body=%s", w.Code, w.Result().Cookies(), w.Body.String())
				}
			}
		})
	}
}

func TestTokenEndpointRefreshRequiresSessionUpdateStore(t *testing.T) {
	t.Parallel()
	e := securityTokenEndpoint(t)
	store := &tokenErrorStore{memorySessionStore: e.Store.(memorySessionStore)}
	e.Store = store
	e.Refresher = refresherFunc(func(context.Context, Session) (Session, error) {
		t.Fatal("provider called without refresh ownership")
		return Session{}, nil
	})

	_, err := e.ResolveSession(securitySessionRequest(http.MethodPost, "/auth/token"))
	if !errors.Is(err, errRefreshStoreNotConfigured) || TokenErrorStatus(err) != http.StatusInternalServerError {
		t.Fatalf("refresh error=%v status=%d want configuration error and 500", err, TokenErrorStatus(err))
	}
}

func TestTokenEndpointRefreshTimeout(t *testing.T) {
	t.Parallel()
	e := securityTokenEndpoint(t)
	store := e.Store.(memorySessionStore)
	e.Store = testSessionUpdateStore{store}
	e.RefreshTimeout = 20 * time.Millisecond
	e.Refresher = refresherFunc(func(ctx context.Context, _ Session) (Session, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > e.RefreshTimeout {
			t.Fatal("refresh did not inherit the configured timeout")
		}
		<-ctx.Done()
		return Session{}, ctx.Err()
	})
	_, err := e.ResolveSession(securitySessionRequest(http.MethodPost, "/auth/token"))
	if !errors.Is(err, context.DeadlineExceeded) || TokenErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("refresh error=%v status=%d want deadline and 503", err, TokenErrorStatus(err))
	}
	if errors.Is(err, ErrRefreshOutcomeUnknown) || !store["session"].RevokedAt.IsZero() {
		t.Fatal("unmarked refresher timeout invalidated the session")
	}
}

func TestBrowserRefreshCancellationDuringIDTokenVerification(t *testing.T) {
	t.Parallel()

	const issuerURL = "https://idp.example"
	key, err := tokenissuer.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tokenissuer.New(tokenissuer.Config{
		Issuer: issuerURL, Audience: "client", ActiveKeyID: "key",
		Keys: []tokenissuer.SigningKey{{KeyID: "key", PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	idToken, _, err := issuer.Mint(context.Background(), auth.Identity{Subject: "user"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, refreshToken string
		wantRevoked        bool
	}{
		{name: "same token", refreshToken: "old"},
		{name: "rotated token", refreshToken: "new", wantRevoked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			keysReleased := make(chan struct{})
			defer close(keysReleased)
			client := &http.Client{Transport: browserTestTransport(func(r *http.Request) (*http.Response, error) {
				var body any
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					body = map[string]any{"issuer": issuerURL, "authorization_endpoint": issuerURL + "/login",
						"token_endpoint": issuerURL + "/token", "jwks_uri": issuerURL + "/keys",
						"id_token_signing_alg_values_supported": []string{"EdDSA"}}
				case "/token":
					body = map[string]string{"access_token": "access", "refresh_token": tc.refreshToken, "id_token": idToken}
				case "/keys":
					cancel()
					<-keysReleased
					body = issuer.JWKS()
				default:
					return nil, fmt.Errorf("unexpected provider path %q", r.URL.Path)
				}
				payload, err := json.Marshal(body)
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(string(payload)))}, nil
			})}
			refresher, err := New(ctx, Config{Issuer: issuerURL, ClientID: "client",
				RedirectURL: "https://app.example/auth/callback", HTTPClient: client, StateStore: fixedStateStore{}})
			if err != nil {
				t.Fatal(err)
			}
			e := securityTokenEndpoint(t)
			store := e.Store.(memorySessionStore)
			session := store["session"]
			session.RefreshToken = "old"
			store["session"] = session
			e.Store = testSessionUpdateStore{store}
			e.Refresher = refresher

			_, err = e.ResolveSession(securitySessionRequest(http.MethodPost, "/auth/token").WithContext(ctx))
			if !errors.Is(err, context.Canceled) || TokenErrorStatus(err) != http.StatusServiceUnavailable {
				t.Fatalf("refresh error=%v status=%d want cancellation and 503", err, TokenErrorStatus(err))
			}
			if unknown := errors.Is(err, ErrRefreshOutcomeUnknown); unknown != tc.wantRevoked {
				t.Fatalf("unknown outcome=%t want %t", unknown, tc.wantRevoked)
			}
			if saved := store["session"]; saved.RefreshToken != "old" || (!saved.RevokedAt.IsZero()) != tc.wantRevoked {
				t.Fatalf("unexpected stored credentials or revocation, want revoked=%t", tc.wantRevoked)
			}
		})
	}
}

func TestBrowserRefreshProviderFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, code     string
		upstream, want int
		wantRevoked    bool
	}{
		{"invalid_grant", "invalid_grant", 400, 401, false},
		{"invalid_client", "invalid_client", 401, 500, false},
		{"unavailable", "server_error", 503, 503, true},
		{"rate_limit", "rate_limited", 429, 503, false},
		{"temporary_code", "temporarily_unavailable", 400, 503, false},
		{"unavailable_over_rejection", "invalid_grant", 503, 503, false},
		{"unknown", "unknown_error", 400, 500, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.upstream)
				fmt.Fprintf(w, `{"error":%q,"error_description":"private provider detail"}`, tc.code)
			}))
			defer server.Close()
			b := &BrowserAuth{oauth2: oauth2.Config{ClientID: "client", Endpoint: oauth2.Endpoint{TokenURL: server.URL, AuthStyle: oauth2.AuthStyleInParams}}}
			e := securityTokenEndpoint(t)
			store := e.Store.(memorySessionStore)
			session := store["session"]
			session.RefreshToken = "refresh"
			store["session"] = session
			e.Store = testSessionUpdateStore{store}
			e.Refresher = b
			_, err := b.RefreshSession(context.Background(), session)
			var providerErr *oauth2.RetrieveError
			if !errors.As(err, &providerErr) || providerErr.ErrorCode != tc.code || TokenErrorStatus(err) != tc.want {
				t.Fatalf("provider error=%v status=%d want %d", err, TokenErrorStatus(err), tc.want)
			}
			w := httptest.NewRecorder()
			e.Handler().ServeHTTP(w, securitySessionRequest(http.MethodPost, "/auth/token"))
			if w.Code != tc.want || strings.Contains(w.Body.String(), "private") || len(w.Result().Cookies()) != 0 {
				t.Fatalf("response=%d %s", w.Code, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("cacheable error response")
			}
			saved := store["session"]
			if saved.RefreshToken != "refresh" || (!saved.RevokedAt.IsZero()) != tc.wantRevoked {
				t.Fatalf("failed refresh stored unexpected state, revoked=%t want %t", !saved.RevokedAt.IsZero(), tc.wantRevoked)
			}
		})
	}
}

func TestBrowserRefreshOnlyRetriesDefiniteClientAuthRejection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		body   string
		calls  int
		cancel bool
	}{
		{"ambiguous response", http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`, 1, false},
		{"client auth rejected", http.StatusUnauthorized, `{"error":"invalid_client"}`, 2, false},
		{"canceled after client auth rejection", http.StatusUnauthorized, `{"error":"invalid_client"}`, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			client := &http.Client{Transport: browserTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				status, body := tc.status, tc.body
				if calls > 1 {
					if r.Header.Get("Authorization") != "" {
						t.Fatal("fallback did not switch client authentication styles")
					}
					status, body = http.StatusOK, `{"access_token":"access","refresh_token":"rotated"}`
				}
				if tc.cancel {
					cancel()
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
			session, err := b.RefreshSession(ctx, Session{RefreshToken: "old"})
			if calls != tc.calls {
				t.Fatalf("provider calls=%d want %d", calls, tc.calls)
			}
			if tc.cancel {
				if !errors.Is(err, context.Canceled) || errors.Is(err, ErrRefreshOutcomeUnknown) || TokenErrorStatus(err) != http.StatusServiceUnavailable {
					t.Fatalf("refresh error=%v want cancellation and 503 with a known outcome", err)
				}
			} else if tc.calls == 1 {
				if !errors.Is(err, ErrRefreshOutcomeUnknown) || TokenErrorStatus(err) != http.StatusServiceUnavailable {
					t.Fatalf("refresh error=%v want unknown outcome and 503", err)
				}
			} else if err != nil || session.RefreshToken != "rotated" {
				t.Fatalf("fallback did not save the rotated token: %v", err)
			}
		})
	}
}

func TestBrowserRefreshDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			const provider = "https://provider.example"
			tokenCalls, redirectCalls := 0, 0
			client := &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error {
					redirectCalls++
					return nil
				},
				Transport: browserTestTransport(func(r *http.Request) (*http.Response, error) {
					response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
					switch r.URL.Path {
					case "/token":
						tokenCalls++
						response.StatusCode = status
						response.Header.Set("Location", provider+"/redirected-token")
					case "/redirected-token":
						t.Fatal("refresh followed a redirect")
					case "/discovery":
						response.StatusCode = http.StatusFound
						response.Header.Set("Location", provider+"/metadata")
					case "/metadata":
					default:
						t.Fatalf("unexpected request to %s", r.URL)
					}
					return response, nil
				}),
			}
			b := &BrowserAuth{httpClient: client, oauth2: oauth2.Config{
				ClientID: "client", Endpoint: oauth2.Endpoint{TokenURL: provider + "/token"},
			}}
			_, err := b.RefreshSession(context.Background(), Session{RefreshToken: "old"})
			var responseErr *oauth2.RetrieveError
			if tokenCalls != 1 || redirectCalls != 0 || !errors.Is(err, ErrRefreshOutcomeUnknown) ||
				!errors.As(err, &responseErr) || responseErr.Response.StatusCode != status {
				t.Fatalf("refresh calls=%d redirects=%d error=%v", tokenCalls, redirectCalls, err)
			}
			res, err := client.Get(provider + "/discovery")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if redirectCalls != 1 || res.StatusCode != http.StatusOK {
				t.Fatal("refresh changed the configured client's redirect policy")
			}
		})
	}
}

func TestSQLMissingSessionRetainsNoRows(t *testing.T) {
	t.Parallel()
	_, err := (SQLSessionStore{}).scanSession(noSessionRow{})
	if !errors.Is(err, sql.ErrNoRows) || !errors.Is(err, ErrInvalidSession) || TokenErrorStatus(err) != http.StatusUnauthorized {
		t.Fatalf("missing session error=%v status=%d", err, TokenErrorStatus(err))
	}
}

type noSessionRow struct{}

func (noSessionRow) Scan(...any) error { return sql.ErrNoRows }

type tokenErrorStore struct {
	memorySessionStore
	getErr, updateErr error
}

func (s *tokenErrorStore) Get(ctx context.Context, id string) (Session, error) {
	if s.getErr != nil {
		return Session{}, s.getErr
	}
	return s.memorySessionStore.Get(ctx, id)
}
func (s *tokenErrorStore) Update(ctx context.Context, session Session) error {
	if s.updateErr != nil {
		return s.updateErr
	}
	return s.memorySessionStore.Update(ctx, session)
}

type testSessionUpdateStore struct{ SessionStore }

func (s testSessionUpdateStore) UpdateSession(ctx context.Context, id string, update func(Session) (Session, error)) (Session, error) {
	session, err := s.Get(ctx, id)
	if err != nil {
		return Session{}, err
	}
	session, err = update(session)
	if err != nil {
		return Session{}, err
	}
	return session, s.Update(ctx, session)
}
