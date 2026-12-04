// Package sqlite provides the durable, local-first implementation of
// store.Store backed by SQLite via the pure-Go modernc.org/sqlite driver
// (no cgo). It is the default persistence backend for Indago.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver

	"github.com/indago/indago/internal/store"
)

// readPoolSize is the number of concurrent read-only connections opened for a
// file-backed database. Reads (UI polling, status, listings) use this pool so
// they never queue behind the single serialized writer connection; WAL lets
// them proceed concurrently with an in-progress write.
const readPoolSize = 4

// closeCheckpointTimeout bounds the WAL checkpoint Close runs before closing
// the handle. The busy timeout is 5s, so a checkpoint that cannot complete
// promptly is abandoned (the WAL file stays, which SQLite tolerates) rather
// than holding process shutdown open.
const closeCheckpointTimeout = 5 * time.Second

// DB is the SQLite-backed store.
type DB struct {
	// db is the serialized single-writer handle (one connection). Every write,
	// migration and transaction goes through it.
	db *sql.DB

	// readDB is a concurrent, query_only pool used for read-only queries on
	// file-backed databases. It is nil for in-memory databases, where a second
	// pool would open a separate, empty database; reads then use db.
	readDB *sql.DB

	// closeOnce makes Close idempotent: shutdown code closes the store
	// explicitly and defers a safety-net Close, and a second checkpoint on a
	// closed handle would fail with "database is closed" for no reason.
	closeOnce sync.Once
	closeErr  error
}

// Open opens (creating if necessary) a SQLite database at path and applies
// pragmas suited to a local-first, single-user workload. Use ":memory:" for an
// ephemeral database (tests).
//
// The caller must call Migrate before use and Close when done.
func Open(path string) (*DB, error) {
	dsn := buildDSN(path)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}
	// One writer connection serializes writes and avoids writer-lock
	// contention; reads go through a separate pool (see below) so they do not
	// queue behind writes.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetConnMaxLifetime(0)

	if err := sqlDB.PingContext(context.Background()); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("sqlite: ping: %w", err)
	}
	d := &DB{db: sqlDB}
	if isMemoryPath(path) {
		return d, nil
	}

	// The writer has already switched the file to WAL (journal_mode is
	// persistent), so the read pool only needs its per-connection pragmas.
	readDB, err := sql.Open("sqlite", buildReadDSN(path))
	if err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("sqlite: open read pool: %w", err)
	}
	readDB.SetMaxOpenConns(readPoolSize)
	readDB.SetMaxIdleConns(readPoolSize)
	readDB.SetConnMaxLifetime(0)
	if err := readDB.PingContext(context.Background()); err != nil {
		_ = readDB.Close()
		_ = sqlDB.Close()
		return nil, fmt.Errorf("sqlite: ping read pool: %w", err)
	}
	d.readDB = readDB
	return d, nil
}

// isMemoryPath reports whether path names an in-memory database, which must
// not get a separate read pool (each pool would see its own empty database).
func isMemoryPath(path string) bool {
	return path == ":memory:" || strings.Contains(path, "mode=memory")
}

// reader returns the handle read-only queries should use: the concurrent
// read pool when one exists, otherwise the writer handle.
func (d *DB) reader() *sql.DB {
	if d.readDB != nil {
		return d.readDB
	}
	return d.db
}

func buildDSN(path string) string {
	// modernc.org/sqlite accepts connection pragmas via repeated _pragma params.
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "synchronous(NORMAL)")
	return "file:" + path + "?" + q.Encode()
}

// buildReadDSN builds the DSN for the read-only pool. query_only makes any
// write attempted through it fail, so a misrouted write is an error rather
// than a second, unserialized writer.
func buildReadDSN(path string) string {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "query_only(ON)")
	q.Add("_pragma", "foreign_keys(ON)")
	return "file:" + path + "?" + q.Encode()
}

// Ping verifies the database is reachable.
func (d *DB) Ping(ctx context.Context) error { return d.db.PingContext(ctx) }

// Close checkpoints the write-ahead log into the main database file and then
// closes the handle. The TRUNCATE checkpoint leaves the WAL empty, so after a
// clean shutdown the database file alone is a complete backup — the same thing
// backup instructions assume when they tell an operator to stop the server and
// copy the data directory. SQLite's own last-connection close does a passive
// checkpoint, but it cannot truncate or remove the WAL while another
// connection still has the database open, so the explicit checkpoint is what
// makes the guarantee hold in that case.
//
// The checkpoint is bounded (closeCheckpointTimeout) and best effort: if it
// cannot complete, Close still closes the handle and returns an error naming
// the reason. Close is idempotent; later calls return the first result.
func (d *DB) Close() error {
	d.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), closeCheckpointTimeout)
		defer cancel()

		// Close the read pool first: an open reader can hold a WAL read mark,
		// which would stop the TRUNCATE checkpoint below from resetting the WAL.
		if d.readDB != nil {
			if cerr := d.readDB.Close(); cerr != nil {
				d.closeErr = fmt.Errorf("sqlite: close read pool: %w", cerr)
			}
		}

		// PRAGMA wal_checkpoint returns one row (busy, log pages, checkpointed
		// pages) on a WAL database and (0, -1, -1) on a non-WAL one (":memory:"
		// in tests), so scanning the row is valid for both.
		var busy, logPages, checked int
		err := d.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checked)
		if err == nil && busy != 0 {
			err = fmt.Errorf("checkpoint incomplete: %d WAL pages remain", logPages)
		}
		if err != nil {
			d.closeErr = errors.Join(d.closeErr, fmt.Errorf("sqlite: wal checkpoint: %w", err))
		}
		if cerr := d.db.Close(); cerr != nil {
			d.closeErr = errors.Join(d.closeErr, cerr)
		}
	})
	return d.closeErr
}

// SQL exposes the underlying *sql.DB for advanced callers (e.g. a persistent
// queue implementation). Most code should use the repository interfaces.
func (d *DB) SQL() *sql.DB { return d.db }

// Ensure DB satisfies store.Store.
var _ store.Store = (*DB)(nil)

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

const tsLayout = time.RFC3339Nano

// ts formats a time as a UTC RFC3339Nano string for storage.
func ts(t time.Time) string { return t.UTC().Format(tsLayout) }

// tsPtr formats a nullable time for storage (nil → SQL NULL).
func tsPtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(tsLayout)
}

// parseTS parses a stored timestamp string.
func parseTS(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(tsLayout, s)
}

// parseTSPtr parses a nullable stored timestamp.
func parseTSPtr(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := time.Parse(tsLayout, ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// boolToInt maps a bool to SQLite's 0/1 integer representation.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
