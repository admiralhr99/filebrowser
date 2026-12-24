package bolt

import (
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/share"
)

// Expired links used to be cut out of the slice that was being ranged over, so
// the one after each of them was skipped, and once enough had expired the stale
// index ran past the end of the shortened slice and panicked.
func TestExpiredSharesArePurged(t *testing.T) {
	t.Parallel()

	past := time.Now().Add(-time.Hour).Unix()
	reads := map[string]func(*share.Storage) ([]*share.Link, error){
		"All":          func(s *share.Storage) ([]*share.Link, error) { return s.All() },
		"FindByUserID": func(s *share.Storage) ([]*share.Link, error) { return s.FindByUserID(1) },
		"Gets":         func(s *share.Storage) ([]*share.Link, error) { return s.Gets("/a", 1) },
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			back := newTestShareBackend(t)
			for hash, expire := range map[string]int64{"a": past, "b": past, "c": 0, "d": past, "e": past} {
				if err := back.Save(&share.Link{Hash: hash, Path: "/a", UserID: 1, Expire: expire}); err != nil {
					t.Fatal(err)
				}
			}

			links, err := read(share.NewStorage(back))
			if err != nil {
				t.Fatal(err)
			}
			if len(links) != 1 || links[0].Hash != "c" {
				t.Errorf("returned links = %v, want only c", links)
			}
			if got := remainingHashes(t, back); len(got) != 1 || got[0] != "c" {
				t.Errorf("stored links = %v, want only c", got)
			}
		})
	}
}
