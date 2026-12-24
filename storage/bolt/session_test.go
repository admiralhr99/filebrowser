package bolt

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/asdine/storm/v3"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/session"
)

func TestSessionRevocation(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "db")
	open := func() (*storm.DB, sessionBackend, *session.Storage) {
		db, err := storm.Open(path)
		if err != nil {
			t.Fatalf("failed to open db: %v", err)
		}
		back := sessionBackend{db: db}
		return db, back, session.NewStorage(back)
	}
	check := func(s *session.Storage, id string, want bool) {
		t.Helper()
		if got, err := s.IsRevoked(id); err != nil || got != want {
			t.Errorf("IsRevoked(%q) = %t, %v; want %t", id, got, err, want)
		}
	}

	db, _, s := open()
	check(s, "a", false)
	for id, expire := range map[string]time.Time{"a": time.Now().Add(time.Hour), "old": time.Now().Add(-time.Hour)} {
		if err := s.Revoke(id, time.Now(), expire); err != nil {
			t.Fatal(err)
		}
	}
	check(s, "a", true)
	check(s, "b", false)

	// It has to outlast a restart, and be forgotten once it is of no use.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, back, s := open()
	defer db.Close()
	if err := s.Revoke("b", time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	check(s, "a", true)
	check(s, "b", true)
	if _, err := back.Get("old"); !errors.Is(err, fberrors.ErrNotExist) {
		t.Errorf("expired revocation was kept: %v", err)
	}

	// One that is yet to take effect can be moved forward, but not put off.
	in := func(d time.Duration) time.Time { return time.Now().Add(d) }
	for _, start := range []time.Time{in(time.Minute), in(time.Second), in(time.Minute)} {
		if err := s.Revoke("c", start, in(time.Hour)); err != nil {
			t.Fatal(err)
		}
		check(s, "c", false)
	}
	time.Sleep(1100 * time.Millisecond)
	check(s, "c", true)
}
