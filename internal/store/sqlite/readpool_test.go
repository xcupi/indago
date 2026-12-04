package sqlite

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/indago/indago/internal/domain"
)

func openMigrated(t *testing.T, path string) *DB {
	t.Helper()
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(context.Background()); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	return db
}

func newProject(name string) *domain.Project {
	now := time.Now()
	return &domain.Project{ID: domain.NewID(), Name: name, CreatedAt: now, UpdatedAt: now}
}

// isReadOnlyErr matches SQLite's refusal to write on a query_only connection.
func isReadOnlyErr(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "readonly")
}

// concurrentReadWrite drives writers and readers against db at the same time
// and fails the test on any error. Run under -race.
func concurrentReadWrite(t *testing.T, db *DB) {
	t.Helper()
	ctx := context.Background()
	const writers, readers, perWorker = 3, 6, 20

	var wg sync.WaitGroup
	errs := make(chan error, (writers+readers)*perWorker)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				p := newProject(fmt.Sprintf("w%d-%d", w, i))
				if err := db.Projects().Create(ctx, p); err != nil {
					errs <- fmt.Errorf("create: %w", err)
					return
				}
				if _, err := db.Projects().Get(ctx, p.ID); err != nil {
					// Read-your-writes across handles: WAL readers see every
					// committed write once they start a new read.
					errs <- fmt.Errorf("get own write: %w", err)
					return
				}
			}
		}(w)
	}
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if _, err := db.Projects().List(ctx); err != nil {
					errs <- fmt.Errorf("list: %w", err)
					return
				}
				if _, err := db.Scans().Overview(ctx, 5); err != nil {
					errs <- fmt.Errorf("overview: %w", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	got, err := db.Projects().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != writers*perWorker {
		t.Fatalf("listed %d projects, want %d", len(got), writers*perWorker)
	}
}

func TestReadPoolFileBacked(t *testing.T) {
	ctx := context.Background()
	db := openMigrated(t, filepath.Join(t.TempDir(), "readpool.db"))
	defer db.Close()

	if db.readDB == nil {
		t.Fatal("file-backed DB has no read pool")
	}
	if db.readDB == db.db {
		t.Fatal("read pool is the writer handle")
	}
	if db.reader() != db.readDB {
		t.Fatal("reader() does not return the read pool")
	}
	if db.SQL() != db.db {
		t.Fatal("SQL() must keep returning the writer handle")
	}
	if got := db.readDB.Stats().MaxOpenConnections; got != readPoolSize {
		t.Fatalf("read pool max open = %d, want %d", got, readPoolSize)
	}
	if got := db.db.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("writer max open = %d, want 1", got)
	}

	var queryOnly int
	if err := db.readDB.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); err != nil {
		t.Fatal(err)
	}
	if queryOnly != 1 {
		t.Fatalf("read pool query_only = %d, want 1", queryOnly)
	}
	var mode string
	if err := db.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}

	if _, err := db.readDB.ExecContext(ctx, `INSERT INTO projects (id, name, created_at, updated_at) VALUES ('x', 'x', '', '')`); !isReadOnlyErr(err) {
		t.Fatalf("INSERT via read pool: err = %v, want readonly error", err)
	}
	if _, err := db.readDB.ExecContext(ctx, `CREATE TABLE should_fail (id INTEGER)`); !isReadOnlyErr(err) {
		t.Fatalf("CREATE via read pool: err = %v, want readonly error", err)
	}

	concurrentReadWrite(t, db)
}

func TestReadPoolInMemory(t *testing.T) {
	db := openMigrated(t, ":memory:")
	defer db.Close()

	if db.readDB != nil {
		t.Fatal(":memory: DB must not open a separate read pool")
	}
	if db.reader() != db.db {
		t.Fatal("reader() must fall back to the writer handle for :memory:")
	}
	concurrentReadWrite(t, db)
}

func TestReadPoolCloseCheckpointsWAL(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "readpool-checkpoint.db")
	walPath := path + "-wal"

	db := openMigrated(t, path)
	concurrentReadWrite(t, db)

	// Leave every read-pool connection idle-but-open, as a polling UI would.
	var wg sync.WaitGroup
	for i := 0; i < readPoolSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := db.Projects().List(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	// A second store keeps the database open, so only the explicit TRUNCATE
	// checkpoint in Close can empty the WAL.
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	before, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat WAL before close: %v", err)
	}
	if before.Size() == 0 {
		t.Fatal("WAL is empty before close; nothing to checkpoint")
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	after, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat WAL after close: %v", err)
	}
	if after.Size() != 0 {
		t.Fatalf("WAL is %d bytes after Close (was %d)", after.Size(), before.Size())
	}
	got, err := other.Projects().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("writes lost after checkpoint")
	}
}
