package bolt

import (
	"errors"

	"github.com/asdine/storm/v3"
	"github.com/asdine/storm/v3/q"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/session"
)

type sessionBackend struct {
	db *storm.DB
}

func (s sessionBackend) Get(id string) (*session.Revocation, error) {
	var v session.Revocation
	err := s.db.One("ID", id, &v)
	if errors.Is(err, storm.ErrNotFound) {
		return nil, fberrors.ErrNotExist
	}

	return &v, err
}

func (s sessionBackend) Save(r *session.Revocation) error {
	return s.db.Save(r)
}

func (s sessionBackend) DeleteExpired(now int64) error {
	err := s.db.Select(q.Lte("Expire", now)).Delete(&session.Revocation{})
	if errors.Is(err, storm.ErrNotFound) {
		return nil
	}
	return err
}
