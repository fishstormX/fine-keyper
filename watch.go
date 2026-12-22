package main

import (
	"errors"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Terminal review follows commits to the local database. A different
// account has no access to the database, so check only the revision there.
func (v *Vault) watchChanges(call reviewCall) (func() error, func(), error) {
	if v.remote {
		current, err := call(Job{Op: "approval.revision"})
		if err != nil {
			return nil, nil, err
		}
		return func() error {
			for {
				time.Sleep(2 * time.Second)
				next, err := call(Job{Op: "approval.revision"})
				if err != nil {
					return err
				}
				if current != next {
					current = next
					return nil
				}
			}
		}, func() {}, nil
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, nil, err
	}
	if err = w.Add(v.dir); err != nil {
		w.Close()
		return nil, nil, err
	}
	return func() error {
		for {
			select {
			case event, ok := <-w.Events:
				if !ok {
					return errors.New("approval watcher closed")
				}
				if filepath.Base(event.Name) == "vault.db" && event.Has(fsnotify.Write) {
					return nil
				}
			case err, ok := <-w.Errors:
				if !ok {
					return errors.New("approval watcher closed")
				}
				return err
			}
		}
	}, func() { w.Close() }, nil
}
