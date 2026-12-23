package traffic

import (
	"context"
	"errors"
)

// CitedFunc returns the ids of the recorded exchanges that something relies on.
type CitedFunc func(context.Context) ([]string, error)

// ErrNotRecorded is returned by Cite for an exchange that is not in the store.
var ErrNotRecorded = errors.New("exchange not found in captured traffic")

// Cite runs record, which stores a citation of exchange id, while nothing can
// delete the exchange. Whoever deletes next sees the citation.
func (t *Traffic) Cite(id string, record func() error) error {
	if err := t.cmu.Acquire(); err != nil {
		return err
	}
	defer t.cmu.Unlock()
	found, err := t.Exists(id)
	if err != nil {
		return err
	}
	if !found {
		return ErrNotRecorded
	}
	return record()
}
