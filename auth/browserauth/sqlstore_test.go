package browserauth

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Exercise database/sql's parameter conversion and scanning without requiring a
// running Postgres server. The scripted rows use the documented session schema.
type sessionTestConn struct {
	write     func(string, []driver.NamedValue) ([]driver.Value, error)
	query     func(string, []driver.NamedValue) []driver.Value
	committed bool
	commitErr error
}
type sessionTestConnector struct{ conn *sessionTestConn }

func (c sessionTestConnector) Connect(context.Context) (driver.Conn, error) { return c.conn, nil }
func (c sessionTestConnector) Driver() driver.Driver                        { return sessionTestDriver{} }

type sessionTestDriver struct{}

func (sessionTestDriver) Open(string) (driver.Conn, error) { return nil, errors.New("use connector") }
func (*sessionTestConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}
func (*sessionTestConn) Close() error                { return nil }
func (c *sessionTestConn) Begin() (driver.Tx, error) { return sessionTestTx{c}, nil }
func (c *sessionTestConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if _, err := c.write(q, args); err != nil {
		return nil, err
	}
	return driver.RowsAffected(1), nil
}
func (c *sessionTestConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.HasSuffix(strings.TrimSpace(q), "returning updated_at") ||
		strings.HasSuffix(q, "returning created_at, updated_at") {
		values, err := c.write(q, args)
		return &sessionTestRows{values: values}, err
	}
	return &sessionTestRows{values: c.query(q, args)}, nil
}

type sessionTestTx struct{ conn *sessionTestConn }

func (tx sessionTestTx) Commit() error {
	tx.conn.committed = tx.conn.commitErr == nil
	return tx.conn.commitErr
}
func (sessionTestTx) Rollback() error { return nil }

type sessionTestRows struct {
	values []driver.Value
	done   bool
}

func (r *sessionTestRows) Columns() []string { return make([]string, len(r.values)) }
func (*sessionTestRows) Close() error        { return nil }
func (r *sessionTestRows) Next(dest []driver.Value) error {
	if r.done || r.values == nil {
		return io.EOF
	}
	r.done = true
	copy(dest, r.values)
	return nil
}

func TestSQLSessionStoreMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		lease      bool
		column     string
		wantColumn string
	}{
		{name: "legacy"},
		{name: "row lock with custom column", column: "app_metadata", wantColumn: "app_metadata"},
		{name: "lease with default column", lease: true, wantColumn: "metadata"},
		{name: "lease with explicit metadata column", lease: true, column: "metadata", wantColumn: "metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enabled := tc.wantColumn != ""
			wantColumn := ", " + tc.wantColumn
			now := time.Now().UTC().Truncate(time.Second)
			session := Session{ID: "sess", Issuer: "https://idp.example", Subject: "user", RefreshToken: "refresh",
				Claims: map[string]any{"connection_id": "idp-value"}, ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}
			var storedMetadata map[string]string
			if enabled {
				storedMetadata = map[string]string{}
				if tc.column != "" {
					storedMetadata["connection_id"] = "trusted"
					session.Metadata = storedMetadata
				}
			}
			claims, _ := json.Marshal(session.Claims)
			row := []driver.Value{session.ID, session.Issuer, session.Subject, session.RefreshToken, claims,
				session.ExpiresAt, nil, nil, now, now}
			if enabled {
				metadata, _ := json.Marshal(storedMetadata)
				row = append(row, metadata)
			}
			conn := &sessionTestConn{}
			db := sql.OpenDB(sessionTestConnector{conn})
			t.Cleanup(func() { _ = db.Close() })
			store := SQLSessionStore{
				DB: db, Now: func() time.Time { return now },
				MetadataColumn: tc.column, UseRefreshLease: tc.lease,
			}
			writes := 0
			conn.write = func(q string, args []driver.NamedValue) ([]driver.Value, error) {
				writes++
				insert := strings.HasPrefix(strings.TrimSpace(q), "insert")
				wantArgs := 10
				if enabled {
					wantArgs++
				}
				if len(args) != wantArgs {
					t.Fatalf("query %q has %d arguments, want %d", q, len(args), wantArgs)
				}
				if enabled && !strings.Contains(q, wantColumn) || !enabled && strings.Contains(q, "metadata") {
					t.Fatalf("metadata column selection: %q", q)
				}
				if enabled {
					var got map[string]string
					if err := json.Unmarshal(args[len(args)-1].Value.([]byte), &got); err != nil {
						t.Fatal(err)
					}
					want := session.Metadata
					if insert {
						want = storedMetadata
					}
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("metadata=%v want=%v", got, want)
					}
				}
				if insert {
					return []driver.Value{args[8].Value, args[9].Value}, nil
				}
				return []driver.Value{now.Add(time.Microsecond)}, nil
			}
			locked := false
			conn.query = func(q string, _ []driver.NamedValue) []driver.Value {
				if enabled && !strings.Contains(q, wantColumn) || !enabled && strings.Contains(q, "metadata") {
					t.Fatalf("metadata select: %q", q)
				}
				locked = strings.Contains(q, "for update")
				return row
			}
			if _, err := store.Create(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			got, err := store.Get(context.Background(), session.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Metadata, storedMetadata) || !reflect.DeepEqual(got.Claims, session.Claims) {
				t.Fatalf("round trip: %+v", got)
			}
			if enabled {
				session.Metadata = map[string]string{"connection_id": "updated"}
			}
			if err := store.Update(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			updated, err := store.UpdateSession(context.Background(), session.ID, func(s Session) (Session, error) {
				if !reflect.DeepEqual(s.Metadata, storedMetadata) {
					t.Fatal("locked read lost metadata")
				}
				s.Metadata = session.Metadata
				s.RefreshToken = "rotated"
				return s, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !locked || !conn.committed || writes != 3 || updated.RefreshToken != "rotated" ||
				!updated.UpdatedAt.Equal(now.Add(time.Microsecond)) {
				t.Fatal("transactional update did not complete")
			}
			if !enabled {
				session.Metadata = map[string]string{"connection_id": "must-not-drop"}
				if _, err := store.Create(context.Background(), session); !errors.Is(err, ErrSessionMetadataDisabled) {
					t.Fatalf("create error=%v", err)
				}
				if err := store.Update(context.Background(), session); !errors.Is(err, ErrSessionMetadataDisabled) {
					t.Fatalf("update error=%v", err)
				}
				if writes != 3 {
					t.Fatal("disabled metadata reached database")
				}
			}
		})
	}
}

func TestSQLSessionStoreRejectsCustomLeaseMetadataColumn(t *testing.T) {
	t.Parallel()

	conn := &sessionTestConn{
		write: func(string, []driver.NamedValue) ([]driver.Value, error) { return nil, nil },
		query: func(string, []driver.NamedValue) []driver.Value { return nil },
	}
	db := sql.OpenDB(sessionTestConnector{conn})
	t.Cleanup(func() { _ = db.Close() })
	store := SQLSessionStore{DB: db, UseRefreshLease: true, MetadataColumn: "app_metadata"}
	ctx := context.Background()
	session := Session{ID: "session", ExpiresAt: time.Now().Add(time.Hour)}

	_, createErr := store.Create(ctx, session)
	_, getErr := store.Get(ctx, session.ID)
	updateErr := store.Update(ctx, session)
	_, editErr := store.UpdateSession(ctx, session.ID, func(Session) (Session, error) {
		t.Fatal("invalid metadata configuration ran the edit callback")
		return Session{}, nil
	})
	for _, operation := range []struct {
		name string
		err  error
	}{
		{name: "Create", err: createErr},
		{name: "Get", err: getErr},
		{name: "Update", err: updateErr},
		{name: "UpdateSession", err: editErr},
	} {
		if !errors.Is(operation.err, errLeaseMetadataColumn) {
			t.Errorf("%s error=%v want invalid lease metadata configuration", operation.name, operation.err)
		}
	}
	if db.Stats().OpenConnections != 0 {
		t.Fatal("invalid metadata configuration reached the database")
	}
}

func TestSQLSessionStoreRejectsStaleUpdate(t *testing.T) {
	t.Parallel()
	for _, lease := range []bool{false, true} {
		name := "row lock"
		if lease {
			name = "lease"
		}
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				revoked bool
				want    error
			}{
				{"after rotation", false, ErrSessionConflict},
				{"after revocation", true, ErrInvalidSession},
			} {
				t.Run(tc.name, func(t *testing.T) {
					version := time.Now().UTC()
					conn := &sessionTestConn{
						write: func(q string, args []driver.NamedValue) ([]driver.Value, error) {
							if !strings.Contains(q, "where id = $1 AND revoked_at IS NULL AND updated_at = $10") ||
								args[9].Value != version {
								t.Fatalf("update does not check the expected active session version: %q", q)
							}
							return nil, nil
						},
						query: func(q string, args []driver.NamedValue) []driver.Value {
							if !strings.Contains(q, "select revoked_at is not null") || args[0].Value != "session" {
								t.Fatalf("unexpected session status lookup: %q", q)
							}
							return []driver.Value{tc.revoked}
						},
					}
					db := sql.OpenDB(sessionTestConnector{conn})
					defer db.Close()
					store := SQLSessionStore{DB: db, UseRefreshLease: lease}
					stale := Session{ID: "session", RefreshToken: "old-token", UpdatedAt: version}
					if err := store.Update(context.Background(), stale); !errors.Is(err, tc.want) {
						t.Fatalf("stale update error=%v want %v", err, tc.want)
					}
				})
			}
		})
	}
}

func TestSQLSessionStoreRefreshLease(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	for _, tc := range []struct {
		name       string
		refreshErr error
		wantErr    error
		revoke     bool
	}{
		{name: "save after cancellation", wantErr: context.Canceled},
		{name: "release after definite rejection", refreshErr: ErrInvalidSession, wantErr: ErrInvalidSession},
		{name: "revoke after unknown outcome", refreshErr: ErrRefreshOutcomeUnknown, wantErr: ErrRefreshOutcomeUnknown, revoke: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &sessionTestConn{}
			db := sql.OpenDB(sessionTestConnector{conn})
			t.Cleanup(func() { _ = db.Close() })
			db.SetMaxOpenConns(1)
			store := SQLSessionStore{DB: db, UseRefreshLease: true}
			var leaseID string
			conn.query = func(q string, args []driver.NamedValue) []driver.Value {
				if strings.HasPrefix(strings.TrimSpace(q), "update ") {
					if !strings.Contains(q, "refresh_lease_id = case when refresh_lease_until is null then $2 end") ||
						!strings.Contains(q, "returning ") || len(args) != 3 {
						t.Fatalf("unexpected claim query %q", q)
					}
					leaseID, _ = args[1].Value.(string)
					if args[0].Value != "session" || leaseID == "" || args[2].Value.(int64) <= 0 {
						t.Fatal("claim did not include a session ID, owner ID, and lifetime")
					}
				}
				return []driver.Value{"session", "issuer", "subject", "old", []byte("{}"),
					now.Add(time.Hour), nil, nil, now, now, []byte(`{"connection_id":"trusted"}`)}
			}
			writes := 0
			conn.write = func(q string, args []driver.NamedValue) ([]driver.Value, error) {
				writes++
				if leaseID == "" || args[len(args)-1].Value != leaseID || !strings.Contains(q, "refresh_lease_id = NULL") {
					t.Fatalf("write does not release the acquired claim: %q", q)
				}
				if tc.refreshErr == nil || tc.revoke {
					wantToken := "rotated"
					if tc.revoke {
						wantToken = "old"
					}
					if len(args) != 12 || args[3].Value != wantToken || (args[7].Value != nil) != tc.revoke ||
						!strings.Contains(q, "metadata = $11") || !strings.Contains(q, "updated_at = $10 AND refresh_lease_id = $12") {
						t.Fatalf("unexpected credential update %q", q)
					}
					return []driver.Value{now.Add(time.Microsecond)}, nil
				} else if len(args) != 2 || !strings.Contains(q, "refresh_lease_id = $2") {
					t.Fatalf("unexpected claim release %q", q)
				}
				return nil, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			endpoint := TokenEndpoint{Store: store, Refresher: refresherFunc(func(_ context.Context, session Session) (Session, error) {
				if db.Stats().InUse != 0 || session.Metadata["connection_id"] != "trusted" {
					t.Fatal("callback held a connection or lost session metadata")
				}
				if tc.refreshErr == nil {
					cancel()
				}
				session.RefreshToken = "rotated"
				return session, tc.refreshErr
			})}
			req := securitySessionRequest(http.MethodPost, "/auth/token").WithContext(ctx)
			if _, err := endpoint.ResolveSession(req); !errors.Is(err, tc.wantErr) || writes != 1 {
				t.Fatalf("writes=%d error=%v want one write and error %v", writes, err, tc.wantErr)
			}
		})
	}
}

func TestSQLSessionStoreLeasesAllowOrdinarySessionEdits(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	claimed := false
	conn := &sessionTestConn{
		query: func(q string, _ []driver.NamedValue) []driver.Value {
			switch {
			case strings.Contains(q, "for update") && strings.Contains(q, "refresh_lease_until is null"):
				if claimed {
					return nil
				}
				return []driver.Value{"session", "issuer", "subject", "old", []byte("{}"), now.Add(time.Hour), nil, nil, now, now, []byte("{}")}
			case strings.Contains(q, "select revoked_at is not null"):
				return []driver.Value{false}
			default:
				t.Fatalf("unexpected edit query %q", q)
				return nil
			}
		},
		write: func(q string, args []driver.NamedValue) ([]driver.Value, error) {
			if !strings.Contains(q, "AND refresh_lease_until IS NULL") || args[2].Value != "edited" || args[3].Value != "old" {
				t.Fatalf("unexpected edit write %q", q)
			}
			return []driver.Value{now.Add(time.Microsecond)}, nil
		},
	}
	db := sql.OpenDB(sessionTestConnector{conn})
	defer db.Close()
	store := SQLSessionStore{DB: db, UseRefreshLease: true}
	ctx := context.Background()

	_, err := store.UpdateSession(ctx, "session", func(session Session) (Session, error) {
		session.Claims = map[string]any{"unsupported": make(chan int)}
		return session, nil
	})
	var unsupported *json.UnsupportedTypeError
	if !errors.As(err, &unsupported) || conn.committed {
		t.Fatalf("invalid edit error=%v committed=%t", err, conn.committed)
	}

	_, err = store.UpdateSession(ctx, "session", func(session Session) (Session, error) {
		session.Subject = "edited"
		return session, nil
	})
	if err != nil || !conn.committed {
		t.Fatalf("valid edit error=%v committed=%t", err, conn.committed)
	}

	claimed = true
	_, err = store.UpdateSession(ctx, "session", func(Session) (Session, error) {
		t.Fatal("edit callback ran during a refresh claim")
		return Session{}, nil
	})
	if !errors.Is(err, ErrSessionConflict) {
		t.Fatalf("edit error=%v want refresh conflict", err)
	}
}

func TestSQLSessionStoreExpiredRefreshLeaseRequiresLogin(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	conn := &sessionTestConn{query: func(q string, _ []driver.NamedValue) []driver.Value {
		if strings.HasPrefix(strings.TrimSpace(q), "select ") {
			return []driver.Value{"session", "issuer", "subject", "old", []byte("{}"), now.Add(time.Hour), nil, nil, now, now, []byte("{}")}
		}
		if !strings.Contains(q, "revoked_at = case when refresh_lease_until is not null then clock_timestamp() end") {
			t.Fatalf("expired claim is not revoked atomically: %q", q)
		}
		return []driver.Value{"session", "issuer", "subject", "old", []byte("{}"), now.Add(time.Hour), nil, now, now, now, []byte("{}")}
	}}
	db := sql.OpenDB(sessionTestConnector{conn})
	defer db.Close()
	store := SQLSessionStore{DB: db, UseRefreshLease: true}
	endpoint := TokenEndpoint{
		Store: store,
		Refresher: refresherFunc(func(context.Context, Session) (Session, error) {
			t.Fatal("expired claim replayed the refresh callback")
			return Session{}, nil
		}),
	}
	_, err := endpoint.ResolveSession(securitySessionRequest(http.MethodPost, "/auth/token"))
	if !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("error=%v want invalid session", err)
	}
}

func TestSQLSessionStoreAlreadyFreshRefreshDoesNotWriteSession(t *testing.T) {
	t.Parallel()
	commitErr := errors.New("could not finish the row-lock transaction")
	for _, tc := range []struct {
		name      string
		lease     bool
		revoked   bool
		commitErr error
	}{
		{name: "row lock"},
		{name: "row lock commit failed", commitErr: commitErr},
		{name: "lease", lease: true},
		{name: "lease revoked before release", lease: true, revoked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			expiresAt := now.Add(time.Hour)
			old := []driver.Value{"session", "issuer", "subject", "old", []byte("{}"), expiresAt, nil, nil, now, now}
			fresh := []driver.Value{"session", "issuer", "subject", "rotated", []byte("{}"), expiresAt, expiresAt, nil, now, now.Add(time.Second)}
			if tc.lease {
				old = append(old, []byte("{}"))
				fresh = append(fresh, []byte(`{"connection_id":"trusted"}`))
			}
			var leaseID any
			released := false
			conn := &sessionTestConn{
				commitErr: tc.commitErr,
				query: func(query string, args []driver.NamedValue) []driver.Value {
					switch {
					case strings.Contains(query, "returning revoked_at is not null"):
						if !tc.lease || leaseID == nil || args[1].Value != leaseID ||
							!strings.Contains(query, "set refresh_lease_id = NULL, refresh_lease_until = NULL") {
							t.Fatalf("unexpected lease release: %q", query)
						}
						released = true
						return []driver.Value{tc.revoked}
					case strings.Contains(query, "returning id,") && tc.lease:
						leaseID = args[1].Value
						return fresh
					case strings.Contains(query, "for update") && !tc.lease:
						return fresh
					case strings.HasPrefix(strings.TrimSpace(query), "select id,"):
						return old
					default:
						t.Fatalf("unexpected query: %q", query)
						return nil
					}
				},
				write: func(query string, _ []driver.NamedValue) ([]driver.Value, error) {
					t.Fatalf("already-fresh session was rewritten: %q", query)
					return nil, nil
				},
			}
			db := sql.OpenDB(sessionTestConnector{conn})
			defer db.Close()
			endpoint := TokenEndpoint{
				Store: SQLSessionStore{DB: db, UseRefreshLease: tc.lease},
				Now:   func() time.Time { return now },
				Refresher: refresherFunc(func(context.Context, Session) (Session, error) {
					t.Fatal("already-fresh session called the provider")
					return Session{}, nil
				}),
			}
			session, err := endpoint.ResolveSession(securitySessionRequest(http.MethodPost, "/auth/token"))
			if tc.lease && !released {
				t.Fatal("refresh lease was not released")
			}
			if tc.commitErr != nil {
				if !errors.Is(err, tc.commitErr) {
					t.Fatalf("release error=%v want transaction completion error", err)
				}
			} else if tc.revoked {
				if !errors.Is(err, ErrInvalidSession) {
					t.Fatalf("release error=%v want invalid session", err)
				}
			} else if err != nil || session.RefreshToken != "rotated" || !session.UpdatedAt.Equal(now.Add(time.Second)) {
				t.Fatalf("expected the existing refreshed session at its stored version, error=%v", err)
			} else if tc.lease && session.Metadata["connection_id"] != "trusted" {
				t.Fatal("fresh session lost metadata")
			}
			if !tc.lease && tc.commitErr == nil && !conn.committed {
				t.Fatal("row-lock transaction was not finished before returning the session")
			}
		})
	}
}

func TestWrappedSQLSessionStorePersistsRefreshOutcome(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	for _, tc := range []struct {
		name       string
		refreshErr error
		wantErr    error
		wantToken  string
	}{
		{"save at deadline", nil, context.DeadlineExceeded, "rotated"},
		{"revoke after dropped response", errors.Join(ErrRefreshOutcomeUnknown, io.ErrUnexpectedEOF), ErrRefreshOutcomeUnknown, "old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &sessionTestConn{
				query: func(_ string, _ []driver.NamedValue) []driver.Value {
					return []driver.Value{"session", "issuer", "subject", "old", []byte("{}"), now.Add(time.Hour), nil, nil, now, now}
				},
				write: func(_ string, args []driver.NamedValue) ([]driver.Value, error) {
					if args[3].Value != tc.wantToken || (args[7].Value != nil) != (tc.refreshErr != nil) {
						t.Fatal("unexpected session state written")
					}
					return []driver.Value{now.Add(time.Microsecond)}, nil
				},
			}
			db := sql.OpenDB(sessionTestConnector{conn})
			defer db.Close()
			store := SQLSessionStore{DB: db}
			wrapped := struct {
				SessionStore
				SessionUpdateStore
			}{store, store}
			endpoint := TokenEndpoint{
				Store:          wrapped,
				RefreshTimeout: 150 * time.Millisecond,
				Refresher: refresherFunc(func(ctx context.Context, session Session) (Session, error) {
					if tc.refreshErr != nil {
						return Session{}, tc.refreshErr
					}
					<-ctx.Done()
					session.RefreshToken = "rotated"
					return session, nil
				}),
			}
			_, err := endpoint.ResolveSession(securitySessionRequest(http.MethodPost, "/auth/token"))
			if !errors.Is(err, tc.wantErr) || TokenErrorStatus(err) != http.StatusServiceUnavailable || !conn.committed {
				t.Fatalf("refresh error=%v committed=%t want %v and a committed outcome", err, conn.committed, tc.wantErr)
			}
		})
	}
}
