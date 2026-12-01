package browserauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"time"

	"github.com/adiom-data/framework/auth"
	"github.com/adiom-data/framework/auth/tokenissuer"
	"golang.org/x/oauth2"
)

// ErrInvalidSession marks a missing or unusable session, including rejected
// refresh credentials. Custom stores and refreshers may wrap this error to
// require a new login. Preserve operational errors instead, or wrap
// auth.ErrUnavailable when a dependency is temporarily unavailable.
var ErrInvalidSession = errors.New("browserauth: invalid session")

// ErrRefreshOutcomeUnknown means the provider may have consumed the refresh
// token but the replacement could not be confirmed. The token endpoint revokes
// a session when its refresher returns or wraps this error.
var ErrRefreshOutcomeUnknown = errors.New("browserauth: upstream refresh outcome is unknown")

var (
	errMissingSession            = fmt.Errorf("%w: missing session", ErrInvalidSession)
	errExpiredSession            = fmt.Errorf("%w: expired session", ErrInvalidSession)
	errRevokedSession            = fmt.Errorf("%w: revoked session", ErrInvalidSession)
	errNotConfigured             = errors.New("browserauth: not configured")
	errSessionStoreNotConfigured = errors.Join(errNotConfigured, errors.New("session store is not configured"))
	errRefreshStoreNotConfigured = errors.Join(errNotConfigured, errors.New("session refresh requires a store that implements SessionUpdateStore"))
	errRepeatedSessionUpdate     = errors.New("browserauth: session store ran the refresh callback more than once")
	errSessionRefreshSkipped     = errors.New("browserauth: session refresh skipped")
)

const DefaultRefreshLeeway = time.Minute
const DefaultRefreshTimeout = 10 * time.Second
const refreshWriteTimeout = 5 * time.Second

// SessionRefresher refreshes upstream browser auth state before token minting.
// Implementations must honor context cancellation and deadlines.
// Return or wrap ErrInvalidSession for rejected credentials and
// ErrRefreshOutcomeUnknown when the token may have been consumed.
// Preserve other failures, or wrap auth.ErrUnavailable for a temporary failure.
type SessionRefresher interface {
	RefreshSession(context.Context, Session) (Session, error)
}

// SessionRefreshChecker is an optional capability for a SessionRefresher.
// CanRefreshSession reports whether the refresher can attempt refresh for the
// given session. Returning false skips refresh for that session. Refreshers
// without this capability are assumed eligible when upstream state is due.
// The endpoint may check before and after acquiring refresh ownership. Keep
// the check read-only and local to the session and refresher configuration.
type SessionRefreshChecker interface {
	CanRefreshSession(Session) bool
}

// TokenEndpoint mints final API tokens from browser auth sessions.
type TokenEndpoint struct {
	Store  SessionStore
	Cookie SessionCookie
	// Refresher enables silent refresh. A store that implements
	// SessionUpdateStore is required when a session needs refresh.
	Refresher     SessionRefresher
	RefreshLeeway time.Duration
	// RefreshTimeout bounds waiting for refresh ownership and the upstream
	// refresh. Nonpositive values use DefaultRefreshTimeout.
	RefreshTimeout time.Duration
	Authorizer     auth.Authorizer
	Issuer         *tokenissuer.Issuer
	Now            func() time.Time
}

// TokenResponse is returned by TokenEndpoint.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
}

// Handler returns an HTTP handler suitable for /auth/token.
func (e TokenEndpoint) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		token, err := e.Mint(r)
		if err != nil {
			status := TokenErrorStatus(err)
			if status >= 500 {
				slog.ErrorContext(r.Context(), "browserauth: token issuance failed", "error", err)
			}
			http.Error(w, tokenErrorMessage(status), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: token})
	})
}

// Mint resolves the browser session, authorizes it, and mints a final API
// token. Use TokenErrorStatus to classify errors in custom HTTP handlers.
func (e TokenEndpoint) Mint(r *http.Request) (string, error) {
	if e.Store == nil {
		return "", errSessionStoreNotConfigured
	}
	if err := e.checkMintConfig(); err != nil {
		return "", err
	}
	session, err := e.ResolveSession(r)
	if err != nil {
		return "", err
	}
	return e.mintFromSession(r.Context(), session)
}

// ResolveSession loads the request's browser session, checks its lifetime and
// revocation state, and refreshes and persists upstream credentials if needed.
// Keep the returned session server-side and treat its fields as read-only.
func (e TokenEndpoint) ResolveSession(r *http.Request) (Session, error) {
	if e.Store == nil {
		return Session{}, errSessionStoreNotConfigured
	}
	ctx := r.Context()
	sessionID, err := e.Cookie.Get(r)
	if err != nil {
		return Session{}, errMissingSession
	}
	session, err := e.Store.Get(ctx, sessionID)
	if err != nil {
		return Session{}, fmt.Errorf("browserauth: load session: %w", err)
	}
	now := e.now()
	if err := checkSessionLifetime(session, now); err != nil {
		return Session{}, err
	}
	if e.shouldRefresh(session, now) {
		session, err = e.refreshSession(ctx, session)
		if err != nil {
			return Session{}, fmt.Errorf("browserauth: refresh session: %w", err)
		}
		if err := checkSessionLifetime(session, e.now()); err != nil {
			return Session{}, err
		}
	}
	external, err := session.ExternalIdentity()
	if err != nil {
		return Session{}, err
	}
	session.Metadata = external.Metadata
	return session, nil
}

// MintFromSession authorizes the unmodified session returned by ResolveSession
// for the current request and signs an API token capped at the session expiry.
func (e TokenEndpoint) MintFromSession(ctx context.Context, session Session) (string, error) {
	if err := e.checkMintConfig(); err != nil {
		return "", err
	}
	return e.mintFromSession(ctx, session)
}

func (e TokenEndpoint) checkMintConfig() error {
	if e.Authorizer == nil {
		return errors.Join(errNotConfigured, errors.New("authorizer is not configured"))
	}
	if e.Issuer == nil {
		return errors.Join(errNotConfigured, errors.New("token issuer is not configured"))
	}
	return nil
}

func (e TokenEndpoint) mintFromSession(ctx context.Context, session Session) (string, error) {
	if err := checkSessionLifetime(session, e.now()); err != nil {
		return "", err
	}
	external, err := session.ExternalIdentity()
	if err != nil {
		return "", err
	}
	external.Claims = maps.Clone(external.Claims)
	identity, err := e.Authorizer.Authorize(ctx, external)
	if err != nil {
		return "", err
	}
	if err := checkSessionExpiry(session.ExpiresAt, e.now()); err != nil {
		return "", err
	}
	token, _, err := e.Issuer.MintWithExpiryLimit(ctx, identity, session.ExpiresAt)
	if errors.Is(err, tokenissuer.ErrExpiryLimitReached) {
		return "", errExpiredSession
	}
	return token, err
}

// TokenErrorStatus maps errors from TokenEndpoint methods to HTTP status codes.
// It returns 200 for nil, 401 for missing or invalid sessions, 403 for explicit
// permission denials, 503 for temporary dependency failures and unknown
// refresh outcomes, and 500 for other errors. Temporary dependency failures
// take precedence over session-rejection markers.
// The status does not expose error details or establish whether an arbitrary
// server error is safe to retry. Callers must use their own generic messages.
func TokenErrorStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, auth.ErrUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return http.StatusServiceUnavailable
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) {
		return http.StatusServiceUnavailable
	}
	var providerErr *oauth2.RetrieveError
	if errors.As(err, &providerErr) {
		if providerErr.Response != nil {
			status := providerErr.Response.StatusCode
			if status == http.StatusTooManyRequests || status >= 500 && status <= 599 {
				return http.StatusServiceUnavailable
			}
		}
		if providerErr.ErrorCode == "temporarily_unavailable" || providerErr.ErrorCode == "server_error" {
			return http.StatusServiceUnavailable
		}
	}
	switch {
	case errors.Is(err, errNotConfigured):
		return http.StatusInternalServerError
	case errors.Is(err, auth.ErrPermissionDenied), errors.Is(err, tokenissuer.ErrPermissionDenied):
		return http.StatusForbidden
	case errors.Is(err, ErrInvalidSession):
		return http.StatusUnauthorized
	case errors.Is(err, ErrRefreshOutcomeUnknown):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func tokenErrorMessage(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "Authentication is required."
	case http.StatusForbidden:
		return "Token issuance is not permitted."
	case http.StatusServiceUnavailable:
		return "Authentication is temporarily unavailable."
	default:
		return "Unable to issue access token."
	}
}

func (e TokenEndpoint) refreshSession(ctx context.Context, session Session) (Session, error) {
	store, ok := e.Store.(SessionUpdateStore)
	if !ok {
		return Session{}, errRefreshStoreNotConfigured
	}
	timeout := e.RefreshTimeout
	if timeout <= 0 {
		timeout = DefaultRefreshTimeout
	}
	refreshCtx, cancelRefresh := context.WithTimeout(ctx, timeout)
	defer cancelRefresh()
	deadline, _ := refreshCtx.Deadline()
	storeCtx, cancelStore := context.WithDeadline(context.WithoutCancel(ctx), deadline.Add(refreshWriteTimeout))
	defer cancelStore()
	storeCtx = context.WithValue(storeCtx, sessionRefreshKey{}, true)
	// While waiting for ownership, cancellation stops the store operation.
	// Once a provider call starts, keep ownership long enough to save its outcome.
	stopWaiting := context.AfterFunc(refreshCtx, cancelStore)
	defer stopWaiting()
	var outcomeErr error
	var unchangedSession Session
	session, err := store.UpdateSession(storeCtx, session.ID, func(locked Session) (Session, error) {
		now := e.now()
		if err := checkSessionLifetime(locked, now); err != nil {
			return Session{}, err
		}
		if !e.shouldRefresh(locked, now) {
			unchangedSession = locked
			return Session{}, errSessionRefreshSkipped
		}
		if err := refreshCtx.Err(); err != nil {
			return Session{}, err
		}
		if !stopWaiting() {
			if err := refreshCtx.Err(); err != nil {
				return Session{}, err
			}
			return Session{}, errRepeatedSessionUpdate
		}
		if err := refreshCtx.Err(); err != nil {
			return Session{}, err
		}
		refreshed, err := e.Refresher.RefreshSession(refreshCtx, locked)
		err = refreshCredentialError(err)
		if errors.Is(err, ErrRefreshOutcomeUnknown) {
			outcomeErr = err
			locked.RevokedAt = e.now()
			return locked, nil
		}
		return refreshed, err
	})
	if isSessionRefreshSkipped(err) {
		session, err = unchangedSession, nil
	}
	if ctxErr := refreshCtx.Err(); ctxErr != nil || err != nil || outcomeErr != nil {
		return Session{}, errors.Join(ctxErr, err, outcomeErr)
	}
	return session, nil
}

// Stores may wrap a callback error. Ignore the no-write signal only if it
// is the sole cause so a store failure still reaches the caller.
func isSessionRefreshSkipped(err error) bool {
	for err != nil {
		if err == errSessionRefreshSkipped {
			return true
		}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			causes := joined.Unwrap()
			if len(causes) != 1 {
				return false
			}
			err = causes[0]
		} else {
			err = errors.Unwrap(err)
		}
	}
	return false
}

func checkSessionLifetime(session Session, now time.Time) error {
	if !session.RevokedAt.IsZero() {
		return errRevokedSession
	}
	return checkSessionExpiry(session.ExpiresAt, now)
}

func checkSessionExpiry(expiresAt, now time.Time) error {
	if !expiresAt.IsZero() && !now.Before(expiresAt) {
		return errExpiredSession
	}
	return nil
}

// OAuth invalid_grant rejects the refresh credential, not the application's
// client configuration. Other provider failures retain their original category.
func refreshCredentialError(err error) error {
	if err == nil || errors.Is(err, ErrInvalidSession) {
		return err
	}
	var providerErr *oauth2.RetrieveError
	if errors.As(err, &providerErr) && providerErr.ErrorCode == "invalid_grant" {
		return fmt.Errorf("%w: %w", ErrInvalidSession, err)
	}
	return err
}

func (e TokenEndpoint) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e TokenEndpoint) shouldRefresh(session Session, now time.Time) bool {
	if e.Refresher == nil {
		return false
	}
	if !session.UpstreamExpiresAt.IsZero() && now.Add(e.refreshLeeway()).Before(session.UpstreamExpiresAt) {
		return false
	}
	switch refresher := e.Refresher.(type) {
	case *BrowserAuth:
		return session.hasRefreshToken()
	case SessionRefreshChecker:
		return refresher.CanRefreshSession(session)
	default:
		return true
	}
}

func (e TokenEndpoint) refreshLeeway() time.Duration {
	if e.RefreshLeeway < 0 {
		return 0
	}
	if e.RefreshLeeway > 0 {
		return e.RefreshLeeway
	}
	return DefaultRefreshLeeway
}
