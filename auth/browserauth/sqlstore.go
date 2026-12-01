package browserauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/adiom-data/framework/auth"
)

const DefaultSessionTable = "auth_sessions"

var tableNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ErrSessionMetadataDisabled reports an attempt to save metadata when the
// SQL session store uses row-lock refresh and has no metadata column configured.
var ErrSessionMetadataDisabled = errors.New("browserauth: session metadata persistence is disabled")

// ErrSessionConflict means a session changed or is being refreshed. Reload
// the session before retrying a write, or use UpdateSession.
var ErrSessionConflict = fmt.Errorf("%w: browserauth: session changed or is being refreshed", auth.ErrUnavailable)

var errSessionIDChanged = errors.New("browserauth: session update changed its ID")
var errLeaseMetadataColumn = errors.New("browserauth: UseRefreshLease requires MetadataColumn to be empty or \"metadata\"")

const sessionColumns = "id, issuer, subject, refresh_token, claims, expires_at, upstream_expires_at, revoked_at, created_at, updated_at"
const sessionMetadataColumn = "metadata"

type sessionScanner interface {
	Scan(...any) error
}

type sessionSQLQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// SQLSessionStore stores sessions in a PostgreSQL-compatible database/sql DB.
type SQLSessionStore struct {
	DB    *sql.DB
	Table string
	Now   func() time.Time
	// MetadataColumn names the JSONB column for Session.Metadata in row-lock
	// mode. Lease mode uses "metadata".
	//
	// Deprecated: Migrate to the standard metadata column and enable UseRefreshLease.
	MetadataColumn string
	// UseRefreshLease coordinates token endpoint refreshes through a
	// short-lived SQL claim, releasing the connection during upstream calls.
	// Add refresh_lease_id, refresh_lease_until, and the "metadata" column
	// before enabling this on all instances that share the session table.
	//
	// The default row-lock mode for token refresh is deprecated and planned
	// for removal. Enable UseRefreshLease to migrate to lease-based refresh.
	UseRefreshLease bool
}

// Create implements SessionStore.
func (s SQLSessionStore) Create(ctx context.Context, session Session) (Session, error) {
	if err := s.validateConfig(); err != nil {
		return Session{}, err
	}
	metadata, err := s.marshalMetadata(session.Metadata)
	if err != nil {
		return Session{}, err
	}
	if session.ID == "" {
		id, err := NewSessionID()
		if err != nil {
			return Session{}, err
		}
		session.ID = id
	}
	if session.ExpiresAt.IsZero() {
		return Session{}, errors.New("browserauth: session expiration is required")
	}
	now := s.now()
	if session.CreatedAt.IsZero() {
		session.CreatedAt = now
	}
	session.UpdatedAt = now
	claims, err := json.Marshal(nonNilClaims(session.Claims))
	if err != nil {
		return Session{}, err
	}
	args := []any{
		session.ID,
		session.Issuer,
		session.Subject,
		session.RefreshToken,
		claims,
		nullTime(session.ExpiresAt),
		nullTime(session.UpstreamExpiresAt),
		nullTime(session.RevokedAt),
		session.CreatedAt,
		session.UpdatedAt,
	}
	placeholders := "$1, $2, $3, $4, $5, $6, $7, $8, $9, $10"
	if s.metadataColumn() != "" {
		args = append(args, metadata)
		placeholders += ", $11"
	}
	err = s.DB.QueryRowContext(ctx, fmt.Sprintf(
		"insert into %s (%s) values (%s) returning created_at, updated_at",
		s.table(), s.columns(), placeholders), args...).Scan(&session.CreatedAt, &session.UpdatedAt)
	if err != nil {
		return Session{}, err
	}
	return session, nil
}

// Get implements SessionStore.
func (s SQLSessionStore) Get(ctx context.Context, id string) (Session, error) {
	if err := s.validateConfig(); err != nil {
		return Session{}, err
	}
	return s.scanSession(s.DB.QueryRowContext(ctx, fmt.Sprintf(`
	select %s
	from %s
	where id = $1
	`, s.columns(), s.table()), id))
}

// Update implements SessionStore. Pass the UpdatedAt from a session returned
// by the store. Update rejects stale or revoked sessions.
func (s SQLSessionStore) Update(ctx context.Context, session Session) error {
	if err := s.validateConfig(); err != nil {
		return err
	}
	_, err := s.update(ctx, s.DB, session, session.UpdatedAt, "")
	return err
}

// UpdateSession implements SessionUpdateStore. Direct edits use a row lock
// and return ErrSessionConflict while a refresh claim is outstanding.
func (s SQLSessionStore) UpdateSession(ctx context.Context, id string, update func(Session) (Session, error)) (Session, error) {
	if err := s.validateConfig(); err != nil {
		return Session{}, err
	}
	if update == nil {
		return Session{}, errors.New("browserauth: session update function is required")
	}
	if s.UseRefreshLease && ctx.Value(sessionRefreshKey{}) == true {
		return s.updateSessionWithLease(ctx, id, update)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Session{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	condition := ""
	if s.UseRefreshLease {
		condition = " and refresh_lease_until is null"
	}
	session, err := s.scanSession(tx.QueryRowContext(ctx, fmt.Sprintf(`
	select %s
	from %s
	where id = $1%s
	for update
	`, s.columns(), s.table(), condition), id))
	if s.UseRefreshLease && errors.Is(err, sql.ErrNoRows) {
		return Session{}, s.sessionWriteConflict(ctx, tx, id)
	}
	if err != nil {
		return Session{}, err
	}
	if !session.RevokedAt.IsZero() {
		return Session{}, errRevokedSession
	}
	version := session.UpdatedAt
	next, err := update(session)
	if !isSessionRefreshSkipped(err) {
		if err != nil {
			return Session{}, err
		}
		if next.ID != id {
			return Session{}, errSessionIDChanged
		}
		session, err = s.update(ctx, tx, next, version, "")
		if err != nil {
			return Session{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Session{}, err
	}
	committed = true
	return session, nil
}

func (s SQLSessionStore) scanSession(row sessionScanner) (Session, error) {
	var session Session
	var claims, metadata []byte
	var refreshToken sql.NullString
	var expiresAt, upstreamExpiresAt, revokedAt sql.NullTime
	dest := []any{
		&session.ID,
		&session.Issuer,
		&session.Subject,
		&refreshToken,
		&claims,
		&expiresAt,
		&upstreamExpiresAt,
		&revokedAt,
		&session.CreatedAt,
		&session.UpdatedAt,
	}
	if s.metadataColumn() != "" {
		dest = append(dest, &metadata)
	}
	err := row.Scan(dest...)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Session{}, fmt.Errorf("%w: %w", ErrInvalidSession, err)
		}
		return Session{}, err
	}
	session.RefreshToken = refreshToken.String
	session.ExpiresAt = expiresAt.Time
	session.UpstreamExpiresAt = upstreamExpiresAt.Time
	session.RevokedAt = revokedAt.Time
	if len(claims) > 0 {
		if err := json.Unmarshal(claims, &session.Claims); err != nil {
			return Session{}, err
		}
	}
	if session.Claims == nil {
		session.Claims = map[string]any{}
	}
	if len(metadata) > 0 {
		if err := json.Unmarshal(metadata, &session.Metadata); err != nil {
			return Session{}, err
		}
	}
	return session, nil
}

func (s SQLSessionStore) update(ctx context.Context, queryer sessionSQLQueryer, session Session, version time.Time, leaseID string) (Session, error) {
	metadata, err := s.marshalMetadata(session.Metadata)
	if err != nil {
		return Session{}, err
	}
	claims, err := json.Marshal(nonNilClaims(session.Claims))
	if err != nil {
		return Session{}, err
	}
	extraAssignments, condition := "", ""
	args := []any{
		session.ID, session.Issuer, session.Subject, session.RefreshToken, claims,
		nullTime(session.ExpiresAt), nullTime(session.UpstreamExpiresAt),
		nullTime(session.RevokedAt), s.now(), version,
	}
	if column := s.metadataColumn(); column != "" {
		extraAssignments = ", " + column + " = $11"
		args = append(args, metadata)
	}
	if leaseID != "" {
		extraAssignments += ", refresh_lease_id = NULL, refresh_lease_until = NULL"
		condition = fmt.Sprintf(" AND refresh_lease_id = $%d AND refresh_lease_until > clock_timestamp()", len(args)+1)
		args = append(args, leaseID)
	} else if s.UseRefreshLease {
		condition = " AND refresh_lease_until IS NULL"
	}
	// The version must advance even when updates share the same timestamp
	// or the application clock moves backwards.
	err = queryer.QueryRowContext(ctx, fmt.Sprintf(`
	update %s
	set issuer = $2,
	    subject = $3,
    refresh_token = $4,
    claims = $5,
    expires_at = $6,
    upstream_expires_at = $7,
    revoked_at = $8,
	    updated_at = greatest(updated_at + interval '1 microsecond', $9::timestamptz)%s
where id = $1 AND revoked_at IS NULL AND updated_at = $10%s
returning updated_at
`, s.table(), extraAssignments, condition), args...).Scan(&session.UpdatedAt)
	if err == nil {
		return session, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Session{}, err
	}
	err = s.sessionWriteConflict(ctx, queryer, session.ID)
	if !s.UseRefreshLease && errors.Is(err, sql.ErrNoRows) {
		// Preserve the legacy no-op for updates to a missing session.
		return session, nil
	}
	return Session{}, err
}

func (s SQLSessionStore) sessionWriteConflict(ctx context.Context, queryer sessionSQLQueryer, id string) error {
	var revoked bool
	err := queryer.QueryRowContext(ctx, fmt.Sprintf("select revoked_at is not null from %s where id = $1", s.table()), id).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %w", ErrInvalidSession, err)
	}
	if err != nil {
		return err
	}
	if revoked {
		return errRevokedSession
	}
	return ErrSessionConflict
}

func (s SQLSessionStore) columns() string {
	if column := s.metadataColumn(); column != "" {
		return sessionColumns + ", " + column
	}
	return sessionColumns
}

func (s SQLSessionStore) metadataColumn() string {
	if s.UseRefreshLease {
		return sessionMetadataColumn
	}
	if s.MetadataColumn != "" && !tableNamePattern.MatchString(s.MetadataColumn) {
		panic("browserauth: invalid SQL session metadata column name")
	}
	return s.MetadataColumn
}

func (s SQLSessionStore) marshalMetadata(metadata map[string]string) ([]byte, error) {
	if s.metadataColumn() == "" {
		if len(metadata) > 0 {
			return nil, ErrSessionMetadataDisabled
		}
		return nil, nil
	}
	if metadata == nil {
		metadata = map[string]string{}
	}
	return json.Marshal(metadata)
}

func (s SQLSessionStore) validateConfig() error {
	if s.DB == nil {
		return errors.New("browserauth: sql session store DB is required")
	}
	if s.UseRefreshLease && s.MetadataColumn != "" && s.MetadataColumn != sessionMetadataColumn {
		return errLeaseMetadataColumn
	}
	return nil
}

// Revoke implements SessionStore.
func (s SQLSessionStore) Revoke(ctx context.Context, id string) error {
	if s.DB == nil {
		return errors.New("browserauth: sql session store DB is required")
	}
	now := s.now()
	_, err := s.DB.ExecContext(ctx, fmt.Sprintf(`
update %s
set revoked_at = $2, updated_at = $2
where id = $1
`, s.table()), id, now)
	return err
}

func (s SQLSessionStore) table() string {
	table := s.Table
	if table == "" {
		table = DefaultSessionTable
	}
	if !tableNamePattern.MatchString(table) {
		panic("browserauth: invalid SQL session table name")
	}
	return table
}

func (s SQLSessionStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func nonNilClaims(claims map[string]any) map[string]any {
	if claims == nil {
		return map[string]any{}
	}
	return claims
}

func nullTime(value time.Time) sql.NullTime {
	return sql.NullTime{Time: value, Valid: !value.IsZero()}
}

var _ SessionStore = SQLSessionStore{}
var _ SessionUpdateStore = SQLSessionStore{}
