package browserauth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const refreshLeasePollInterval = 100 * time.Millisecond

func (s SQLSessionStore) updateSessionWithLease(ctx context.Context, id string, update func(Session) (Session, error)) (Session, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultRefreshTimeout)
		defer cancel()
		deadline, _ = ctx.Deadline()
	}
	leaseID, err := NewSessionID()
	if err != nil {
		return Session{}, err
	}
	session, err := s.acquireRefreshLease(ctx, id, leaseID, deadline)
	if err != nil {
		return Session{}, err
	}
	if err := ctx.Err(); err != nil {
		return Session{}, errors.Join(err, s.releaseRefreshLease(ctx, id, leaseID))
	}
	version := session.UpdatedAt
	next, err := update(session)
	if isSessionRefreshSkipped(err) {
		return s.finishUnchangedSession(ctx, session, leaseID)
	}
	if err != nil {
		return Session{}, errors.Join(err, s.releaseRefreshLease(ctx, id, leaseID))
	}
	if next.ID != id {
		return Session{}, errSessionIDChanged
	}
	return s.update(ctx, s.DB, next, version, leaseID)
}

func (s SQLSessionStore) finishUnchangedSession(ctx context.Context, session Session, leaseID string) (Session, error) {
	// A concurrent logout can revoke the row while the lease is held.
	var revoked bool
	err := s.DB.QueryRowContext(ctx, fmt.Sprintf(`
update %s set refresh_lease_id = NULL, refresh_lease_until = NULL
where id = $1 and refresh_lease_id = $2
returning revoked_at is not null
`, s.table()), session.ID, leaseID).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, s.sessionWriteConflict(ctx, s.DB, session.ID)
	}
	if err != nil {
		return Session{}, errors.Join(err, s.releaseRefreshLease(ctx, session.ID, leaseID))
	}
	if revoked {
		return Session{}, errRevokedSession
	}
	return session, nil
}

func (s SQLSessionStore) releaseRefreshLease(ctx context.Context, id, leaseID string) error {
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshWriteTimeout)
	defer cancel()
	// A failed write leaves the claim in place. Expired claims are revoked
	// by the next refresh attempt, since the provider may have rotated.
	_, err := s.DB.ExecContext(writeCtx, fmt.Sprintf(`
update %s set refresh_lease_id = NULL, refresh_lease_until = NULL
where id = $1 and refresh_lease_id = $2
`, s.table()), id, leaseID)
	return err
}

func (s SQLSessionStore) acquireRefreshLease(ctx context.Context, id, leaseID string, deadline time.Time) (Session, error) {
	// An expired claim may belong to a worker that crashed after sending
	// the refresh. Revoke that session in the same statement instead of
	// handing out its possibly spent refresh token.
	query := fmt.Sprintf(`
update %s
set revoked_at = case when refresh_lease_until is not null then clock_timestamp() end,
    updated_at = case when refresh_lease_until is not null then clock_timestamp() else updated_at end,
    refresh_lease_id = case when refresh_lease_until is null then $2 end,
    refresh_lease_until = case when refresh_lease_until is null then clock_timestamp() + ($3::bigint * interval '1 millisecond') end
where id = $1 and revoked_at is null
  and (refresh_lease_until is null or refresh_lease_until <= clock_timestamp())
returning %s
`, s.table(), s.columns())
	ticker := time.NewTicker(refreshLeasePollInterval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return Session{}, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return Session{}, context.DeadlineExceeded
		}
		// Round up to keep the claim through the entire store deadline.
		leaseMillis := remaining.Milliseconds() + 1
		session, err := s.scanSession(s.DB.QueryRowContext(ctx, query, id, leaseID, leaseMillis))
		if !errors.Is(err, sql.ErrNoRows) {
			if err != nil {
				// The write may have succeeded even if reading its result failed.
				// No provider call started, so it is safe to release our claim.
				return Session{}, errors.Join(err, s.releaseRefreshLease(ctx, id, leaseID))
			}
			if !session.RevokedAt.IsZero() {
				return Session{}, errRevokedSession
			}
			return session, nil
		}
		// A miss can mean an active lease, a revoked row, or a deleted session.
		session, err = s.Get(ctx, id)
		if err != nil {
			return Session{}, err
		}
		if err := checkSessionLifetime(session, s.now()); err != nil {
			return Session{}, err
		}
		select {
		case <-ctx.Done():
			return Session{}, ctx.Err()
		case <-ticker.C:
		}
	}
}
