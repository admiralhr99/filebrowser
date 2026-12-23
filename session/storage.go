// Package session keeps track of the sessions that ended before their tokens
// expired.
package session

import (
	"errors"
	"time"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
)

// Revocation marks a session whose tokens are no longer accepted.
type Revocation struct {
	ID string `storm:"id"`
	// Expire is the time, in seconds since the epoch, from which on all the
	// tokens of the session have expired and there is no need to remember it.
	Expire int64
}

// StorageBackend is the interface to implement for a revocation storage.
type StorageBackend interface {
	Get(id string) (*Revocation, error)
	Save(r *Revocation) error
	DeleteExpired(now int64) error
}

// Storage is a revocation storage.
type Storage struct {
	back StorageBackend
}

// NewStorage creates a revocation storage from a backend.
func NewStorage(back StorageBackend) *Storage {
	return &Storage{back: back}
}

// Revoke ends the session with the given ID, whose last token expires at expire.
func (s *Storage) Revoke(id string, expire time.Time) error {
	if err := s.back.DeleteExpired(time.Now().Unix()); err != nil {
		return err
	}

	// Rounded up, so that no token outlives it.
	return s.back.Save(&Revocation{ID: id, Expire: expire.Unix() + 1})
}

// IsRevoked reports whether the session with the given ID was ended.
func (s *Storage) IsRevoked(id string) (bool, error) {
	_, err := s.back.Get(id)
	if errors.Is(err, fberrors.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
