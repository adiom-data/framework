package browserauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adiom-data/framework/auth"
	"github.com/adiom-data/framework/auth/tokenissuer"
)

func TestTokenEndpointMintsFromSession(t *testing.T) {
	t.Parallel()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tokenissuer.New(tokenissuer.Config{
		Issuer:      "https://auth.example.com",
		ActiveKeyID: "test-key",
		Keys:        []tokenissuer.SigningKey{{KeyID: "test-key", PrivateKey: privateKey}},
	})
	if err != nil {
		t.Fatal(err)
	}

	expiresAt := time.Now().Truncate(time.Second).Add(2 * time.Minute)
	store := memorySessionStore{
		"sess_1": {
			ID:           "sess_1",
			Issuer:       "https://idp.example.com",
			Subject:      "upstream-1",
			RefreshToken: "refresh",
			Claims:       map[string]any{"email": "user@example.com"},
			ExpiresAt:    expiresAt,
		},
	}
	endpoint := TokenEndpoint{
		Store:  store,
		Cookie: SessionCookie{},
		Authorizer: auth.AuthorizerFunc(func(_ context.Context, external auth.ExternalIdentity) (auth.Identity, error) {
			if external.Issuer != "https://idp.example.com" || external.Subject != "upstream-1" {
				t.Fatalf("external=%+v", external)
			}
			return auth.Identity{Subject: "user-1", Scopes: []string{"read"}}, nil
		}),
		Issuer: issuer,
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/token", nil)
	req.AddCookie(&http.Cookie{Name: DefaultSessionCookieName, Value: "sess_1"})
	token, err := endpoint.Mint(req)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" {
		t.Fatalf("subject=%q want user-1", claims.Subject)
	}
	if got := claims.Expiry.Time(); !got.Equal(expiresAt) {
		t.Fatalf("JWT expiry=%s want %s", got, expiresAt)
	}
}

func TestTokenEndpointResolveSessionAndMint(t *testing.T) {
	t.Parallel()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tokenissuer.New(tokenissuer.Config{
		Issuer:      "https://auth.example.com",
		ActiveKeyID: "test-key",
		Keys:        []tokenissuer.SigningKey{{KeyID: "test-key", PrivateKey: privateKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	createdAt := now.Add(-time.Hour)
	expiresAt := now.Add(2 * time.Minute)
	upstreamExpiresAt := now.Add(10 * time.Minute)
	store := memorySessionStore{
		"sess_1": {
			ID:                "sess_1",
			Issuer:            "https://idp.example.com",
			Subject:           "upstream-1",
			RefreshToken:      "refresh-1",
			Claims:            map[string]any{"email": "old@example.com"},
			Metadata:          map[string]string{"connection_id": "trusted"},
			ExpiresAt:         expiresAt,
			UpstreamExpiresAt: now.Add(30 * time.Second),
			CreatedAt:         createdAt,
			UpdatedAt:         createdAt,
		},
	}
	resolver := TokenEndpoint{
		Store: testSessionUpdateStore{store},
		Refresher: refresherFunc(func(_ context.Context, session Session) (Session, error) {
			if session.Metadata["connection_id"] != "trusted" {
				t.Fatal("refresher did not receive session metadata")
			}
			session.RefreshToken = "refresh-2"
			session.Claims = map[string]any{"email": "new@example.com", "metadata": map[string]any{"connection_id": "idp-value"}}
			session.UpdatedAt = now
			session.UpstreamExpiresAt = upstreamExpiresAt
			return session, nil
		}),
	}
	minter := TokenEndpoint{
		Authorizer: auth.AuthorizerFunc(func(_ context.Context, external auth.ExternalIdentity) (auth.Identity, error) {
			if external.Claims["email"] != "new@example.com" {
				t.Fatalf("email claim=%v want new@example.com", external.Claims["email"])
			}
			if external.Metadata["connection_id"] != "trusted" {
				t.Fatal("authorizer lost trusted session metadata")
			}
			external.Metadata["connection_id"] = "authorizer-mutation"
			return auth.Identity{Subject: "user-1"}, nil
		}),
		Issuer: issuer,
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/token", nil)
	req.AddCookie(&http.Cookie{Name: DefaultSessionCookieName, Value: "sess_1"})
	session, err := resolver.ResolveSession(req)
	if err != nil {
		t.Fatal(err)
	}
	if got := store["sess_1"].RefreshToken; got != "refresh-2" {
		t.Fatalf("refresh token=%q want refresh-2", got)
	}
	if got := session.Metadata["connection_id"]; got != "trusted" {
		t.Fatalf("resolved connection ID=%q want trusted", got)
	}
	if got := session.Claims["email"]; got != "new@example.com" {
		t.Fatalf("resolved email claim=%v want new@example.com", got)
	}
	if !session.CreatedAt.Equal(createdAt) || !session.UpdatedAt.Equal(now) ||
		!session.ExpiresAt.Equal(expiresAt) || !session.UpstreamExpiresAt.Equal(upstreamExpiresAt) {
		t.Fatal("resolved session lost its timestamps")
	}
	if session.ID != "sess_1" || session.RefreshToken != "refresh-2" {
		t.Fatal("resolved session lost its ID or refresh token")
	}
	token, err := minter.MintFromSession(req.Context(), session)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" {
		t.Fatalf("subject=%q want user-1", claims.Subject)
	}
	if got := claims.Expiry.Time(); !got.Equal(expiresAt) {
		t.Fatalf("JWT expiry=%s want %s", got, expiresAt)
	}
	if got := session.Metadata["connection_id"]; got != "trusted" {
		t.Fatalf("authorizer changed resolved connection ID to %q", got)
	}
	if store["sess_1"].Metadata["connection_id"] != "trusted" {
		t.Fatal("authorizer mutated stored metadata")
	}
}

func TestTokenEndpointMintFromSessionRejectsUnusableSession(t *testing.T) {
	t.Parallel()

	endpoint := securityTokenEndpoint(t)
	endpoint.Authorizer = auth.AuthorizerFunc(func(context.Context, auth.ExternalIdentity) (auth.Identity, error) {
		t.Fatal("authorizer called for invalid session")
		return auth.Identity{}, nil
	})
	req := securitySessionRequest(http.MethodPost, "/auth/token")
	if _, err := endpoint.MintFromSession(req.Context(), Session{}); err == nil {
		t.Fatalf("error=%v want invalid session", err)
	}
	now := time.Now()
	endpoint.Now = func() time.Time { return now }
	session, err := endpoint.ResolveSession(req)
	if err != nil {
		t.Fatal(err)
	}
	revoked := session
	revoked.RevokedAt = now
	if _, err := endpoint.MintFromSession(req.Context(), revoked); !errors.Is(err, errRevokedSession) {
		t.Fatalf("error=%v want revoked session", err)
	}
	now = session.ExpiresAt
	if _, err := endpoint.MintFromSession(req.Context(), session); !errors.Is(err, errExpiredSession) {
		t.Fatalf("error=%v want expired session", err)
	}
}

func TestTokenEndpointRejectsSessionThatExpiresDuringRefresh(t *testing.T) {
	t.Parallel()

	endpoint := securityTokenEndpoint(t)
	endpoint.Store = testSessionUpdateStore{endpoint.Store}
	now := time.Now()
	endpoint.Now = func() time.Time { return now }
	endpoint.Refresher = refresherFunc(func(_ context.Context, session Session) (Session, error) {
		now = session.ExpiresAt
		return session, nil
	})
	w := httptest.NewRecorder()
	endpoint.Handler().ServeHTTP(w, securitySessionRequest(http.MethodPost, "/auth/token"))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", w.Code)
	}
}

func TestTokenEndpointRejectsSessionThatExpiresDuringAuthorization(t *testing.T) {
	t.Parallel()

	endpoint := securityTokenEndpoint(t)
	expiresAt := endpoint.Store.(memorySessionStore)["session"].ExpiresAt
	now := expiresAt.Add(-time.Second)
	endpoint.Now = func() time.Time { return now }
	endpoint.Authorizer = auth.AuthorizerFunc(func(context.Context, auth.ExternalIdentity) (auth.Identity, error) {
		now = expiresAt
		return auth.Identity{Subject: "user"}, nil
	})
	req := securitySessionRequest(http.MethodPost, "/auth/token")
	session, err := endpoint.ResolveSession(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.MintFromSession(req.Context(), session); !errors.Is(err, errExpiredSession) {
		t.Fatalf("MintFromSession error=%v want expired session", err)
	}
	now = expiresAt.Add(-time.Second)
	if _, err := endpoint.Mint(req); !errors.Is(err, errExpiredSession) {
		t.Fatalf("Mint error=%v want expired session", err)
	}
}

func TestTokenEndpointWithBuiltInRefresherAndPlainStore(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		refreshToken string
		wantErr      error
	}{
		{name: "no refresh token"},
		{name: "blank refresh token", refreshToken: " \t"},
		{name: "has refresh token", refreshToken: "refresh", wantErr: errRefreshStoreNotConfigured},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := securityTokenEndpoint(t)
			store := endpoint.Store.(memorySessionStore)
			session := store["session"]
			session.RefreshToken = tc.refreshToken
			session.UpstreamExpiresAt = time.Now().Add(-time.Minute)
			store[session.ID] = session
			endpoint.Refresher = &BrowserAuth{}

			token, err := endpoint.Mint(securitySessionRequest(http.MethodPost, "/auth/token"))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Mint error=%v want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && token == "" {
				t.Fatal("expected an API token for an active browser session")
			}
		})
	}
}

func TestTokenEndpointChecksCustomRefreshEligibility(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		optIn        bool
		initialToken string
		lockedToken  string
		fresh        bool
		wantClaim    bool
		wantRefresh  bool
		wantChecks   int
	}{
		{name: "ineligible before claim", optIn: true, wantChecks: 1},
		{name: "eligibility changes before claim", optIn: true, initialToken: "old", wantClaim: true, wantChecks: 2},
		{name: "eligible", optIn: true, initialToken: "old", lockedToken: "new", wantClaim: true, wantRefresh: true, wantChecks: 2},
		{name: "fresh upstream state", optIn: true, fresh: true},
		{name: "embedded browser refresher without checker", wantClaim: true, wantRefresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := securityTokenEndpoint(t)
			initial := endpoint.Store.(memorySessionStore)["session"]
			initial.RefreshToken = tc.initialToken
			initial.UpstreamExpiresAt = time.Now().Add(-time.Minute)
			if tc.fresh {
				initial.UpstreamExpiresAt = time.Now().Add(time.Hour)
			}
			locked := initial
			locked.RefreshToken = tc.lockedToken
			store := &lockedSessionStore{initial: initial, locked: locked}
			endpoint.Store = store

			refresher := refresherFunc(func(_ context.Context, session Session) (Session, error) {
				if !tc.wantRefresh {
					t.Fatal("refresher called for an ineligible session")
				}
				if session.RefreshToken != tc.lockedToken {
					t.Fatal("refresher did not receive the session under ownership")
				}
				return session, nil
			})
			endpoint.Refresher = embeddedBrowserRefresher{BrowserAuth: &BrowserAuth{}, refresh: refresher}
			checks := 0
			if tc.optIn {
				endpoint.Refresher = checkingRefresher{
					refresherFunc: refresher,
					check: func(session Session) bool {
						checks++
						return session.hasRefreshToken()
					},
				}
			}

			token, err := endpoint.Mint(securitySessionRequest(http.MethodPost, "/auth/token"))
			if err != nil || token == "" {
				t.Fatalf("expected a token for the active browser session: %v", err)
			}
			if store.updateCalled != tc.wantClaim || store.updated != tc.wantRefresh || checks != tc.wantChecks {
				t.Fatalf("ownership=%t wrote=%t checks=%d, want ownership=%t wrote=%t checks=%d",
					store.updateCalled, store.updated, checks, tc.wantClaim, tc.wantRefresh, tc.wantChecks)
			}
		})
	}
}

func TestTokenEndpointSkipsRefreshWhenUpstreamTokenIsFresh(t *testing.T) {
	t.Parallel()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tokenissuer.New(tokenissuer.Config{
		Issuer:      "https://auth.example.com",
		ActiveKeyID: "test-key",
		Keys:        []tokenissuer.SigningKey{{KeyID: "test-key", PrivateKey: privateKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	store := memorySessionStore{
		"sess_1": {
			ID:                "sess_1",
			Issuer:            "https://idp.example.com",
			Subject:           "upstream-1",
			RefreshToken:      "refresh-1",
			Claims:            map[string]any{"email": "old@example.com"},
			ExpiresAt:         now.Add(time.Hour),
			UpstreamExpiresAt: now.Add(10 * time.Minute),
		},
	}
	endpoint := TokenEndpoint{
		Store: store,
		Refresher: refresherFunc(func(context.Context, Session) (Session, error) {
			t.Fatal("refresh should not be called")
			return Session{}, nil
		}),
		Authorizer: auth.AuthorizerFunc(func(_ context.Context, external auth.ExternalIdentity) (auth.Identity, error) {
			if external.Claims["email"] != "old@example.com" {
				t.Fatalf("email claim=%v want old@example.com", external.Claims["email"])
			}
			return auth.Identity{Subject: "user-1"}, nil
		}),
		Issuer: issuer,
		Now:    func() time.Time { return now },
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/token", nil)
	req.AddCookie(&http.Cookie{Name: DefaultSessionCookieName, Value: "sess_1"})
	if _, err := endpoint.Mint(req); err != nil {
		t.Fatal(err)
	}
}

func TestTokenEndpointRechecksRefreshAfterSessionUpdateLock(t *testing.T) {
	t.Parallel()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tokenissuer.New(tokenissuer.Config{
		Issuer:      "https://auth.example.com",
		ActiveKeyID: "test-key",
		Keys:        []tokenissuer.SigningKey{{KeyID: "test-key", PrivateKey: privateKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	store := &lockedSessionStore{
		initial: Session{
			ID:                "sess_1",
			Issuer:            "https://idp.example.com",
			Subject:           "upstream-1",
			RefreshToken:      "refresh-1",
			Claims:            map[string]any{"email": "old@example.com"},
			ExpiresAt:         now.Add(time.Hour),
			UpstreamExpiresAt: now.Add(30 * time.Second),
		},
		locked: Session{
			ID:                "sess_1",
			Issuer:            "https://idp.example.com",
			Subject:           "upstream-1",
			RefreshToken:      "refresh-2",
			Claims:            map[string]any{"email": "new@example.com"},
			ExpiresAt:         now.Add(time.Hour),
			UpstreamExpiresAt: now.Add(10 * time.Minute),
		},
	}
	endpoint := TokenEndpoint{
		Store: store,
		Refresher: refresherFunc(func(context.Context, Session) (Session, error) {
			t.Fatal("refresh should not be called after lock recheck")
			return Session{}, nil
		}),
		Authorizer: auth.AuthorizerFunc(func(_ context.Context, external auth.ExternalIdentity) (auth.Identity, error) {
			if external.Claims["email"] != "new@example.com" {
				t.Fatalf("email claim=%v want new@example.com", external.Claims["email"])
			}
			return auth.Identity{Subject: "user-1"}, nil
		}),
		Issuer: issuer,
		Now:    func() time.Time { return now },
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/token", nil)
	req.AddCookie(&http.Cookie{Name: DefaultSessionCookieName, Value: "sess_1"})
	if _, err := endpoint.Mint(req); err != nil {
		t.Fatal(err)
	}
	if !store.updateCalled || store.updated {
		t.Fatal("a fresh session should be checked under ownership without writing it")
	}
	store.cleanupErr = errors.New("store failed to release ownership")
	if _, err := endpoint.Mint(req); !errors.Is(err, store.cleanupErr) {
		t.Fatalf("mint error=%v want ownership release error", err)
	}
}

func TestTokenEndpointHandlerReportsMisconfigurationAsServerError(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", nil)
	TokenEndpoint{}.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want %d body=%q", rec.Code, http.StatusInternalServerError, rec.Body.String())
	}
}

func TestTokenEndpointHandlerReportsAccessToken(t *testing.T) {
	t.Parallel()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tokenissuer.New(tokenissuer.Config{
		Issuer:      "https://auth.example.com",
		ActiveKeyID: "test-key",
		Keys:        []tokenissuer.SigningKey{{KeyID: "test-key", PrivateKey: privateKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := TokenEndpoint{
		Store: memorySessionStore{
			"sess_1": {
				ID:        "sess_1",
				Issuer:    "https://idp.example.com",
				Subject:   "upstream-1",
				ExpiresAt: time.Now().Add(time.Hour),
			},
		},
		Authorizer: auth.AuthorizerFunc(func(context.Context, auth.ExternalIdentity) (auth.Identity, error) {
			return auth.Identity{Subject: "user-1"}, nil
		}),
		Issuer: issuer,
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/token", nil)
	req.AddCookie(&http.Cookie{Name: DefaultSessionCookieName, Value: "sess_1"})

	endpoint.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want %d body=%q", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.AccessToken == "" {
		t.Fatal("access token is empty")
	}
}

func TestSessionCookieDefaultsSecure(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	SessionCookie{}.Set(rec, "sess_1", time.Now().Add(time.Hour))
	if got := rec.Result().Header.Get("Set-Cookie"); !strings.Contains(got, "Secure") {
		t.Fatalf("session cookie is not secure: %q", got)
	}
}

func TestSessionCookieAllowsExplicitInsecure(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	SessionCookie{Insecure: true}.Set(rec, "sess_1", time.Now().Add(time.Hour))
	if got := rec.Result().Header.Get("Set-Cookie"); strings.Contains(got, "Secure") {
		t.Fatalf("session cookie is secure: %q", got)
	}
}

type memorySessionStore map[string]Session

func (m memorySessionStore) Create(_ context.Context, session Session) (Session, error) {
	m[session.ID] = session
	return session, nil
}

func (m memorySessionStore) Get(_ context.Context, id string) (Session, error) {
	return m[id], nil
}

func (m memorySessionStore) Update(_ context.Context, session Session) error {
	m[session.ID] = session
	return nil
}

func (m memorySessionStore) Revoke(_ context.Context, id string) error {
	session := m[id]
	session.RevokedAt = time.Now()
	m[id] = session
	return nil
}

type refresherFunc func(context.Context, Session) (Session, error)

func (f refresherFunc) RefreshSession(ctx context.Context, session Session) (Session, error) {
	return f(ctx, session)
}

type checkingRefresher struct {
	refresherFunc
	check func(Session) bool
}

func (r checkingRefresher) CanRefreshSession(session Session) bool {
	return r.check(session)
}

type embeddedBrowserRefresher struct {
	*BrowserAuth
	refresh refresherFunc
}

func (r embeddedBrowserRefresher) RefreshSession(ctx context.Context, session Session) (Session, error) {
	return r.refresh(ctx, session)
}

type lockedSessionStore struct {
	initial      Session
	locked       Session
	updateCalled bool
	updated      bool
	cleanupErr   error
}

func (s *lockedSessionStore) Create(context.Context, Session) (Session, error) {
	return Session{}, nil
}

func (s *lockedSessionStore) Get(context.Context, string) (Session, error) {
	return s.initial, nil
}

func (s *lockedSessionStore) Update(context.Context, Session) error {
	return nil
}

func (s *lockedSessionStore) Revoke(context.Context, string) error {
	return nil
}

func (s *lockedSessionStore) UpdateSession(_ context.Context, _ string, update func(Session) (Session, error)) (Session, error) {
	s.updateCalled = true
	session, err := update(s.locked)
	if err != nil {
		return Session{}, fmt.Errorf("session update: %w", errors.Join(err, s.cleanupErr))
	}
	s.updated = true
	s.locked = session
	return session, nil
}
