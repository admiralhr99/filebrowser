// Package session keeps track of the sessions and tokens that were ended before
// they expired.
package session

import (
	"errors"
	"time"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
)

// Revocation marks a session, or a single token, that is no longer accepted.
type Revocation struct {
	ID string `storm:"id"`
	// Start is the time, in seconds since the epoch, that it takes effect.
	Start int64
	// Expire is the time, in seconds since the epoch, from which on the tokens
	// it is about have expired and there is no need to remember it.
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

// Revoke ends the session or token with the given ID from start on. The last
// token it is about expires at expire. It cannot be put off by revoking it again.
func (s *Storage) Revoke(id string, start, expire time.Time) error {
	if err := s.back.DeleteExpired(time.Now().Unix()); err != nil {
		return err
	}

	// Rounded up, so that no token outlives it.
	r := &Revocation{ID: id, Start: start.Unix(), Expire: expire.Unix() + 1}

	previous, err := s.back.Get(id)
	if err == nil {
		r.Start = min(r.Start, previous.Start)
		r.Expire = max(r.Expire, previous.Expire)
	} else if !errors.Is(err, fberrors.ErrNotExist) {
		return err
	}

	return s.back.Save(r)
}

// IsRevoked reports whether the session or token with the given ID was ended.
func (s *Storage) IsRevoked(id string) (bool, error) {
	r, err := s.back.Get(id)
	if errors.Is(err, fberrors.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return r.Start <= time.Now().Unix(), nil
}
