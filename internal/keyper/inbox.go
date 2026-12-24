package keyper

import (
	"crypto/rand"
	"database/sql"
	"errors"

	"golang.org/x/crypto/nacl/box"

	"github.com/fishstormX/fine-keyper/internal/action"
)

// A locked vault can receive proposals without exposing its managed key.
// Only the public half is available to the submitter. Older vaults provision
// this on their first authenticated use after upgrading.
func (v *Vault) prepareInbox(key []byte) error {
	var exists int
	if err := v.db.QueryRow("SELECT count(*) FROM inbox_keys WHERE id=?", v.id).Scan(&exists); err != nil || exists > 0 {
		return err
	}
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(priv[:])
	_, err = v.db.Exec("INSERT OR IGNORE INTO inbox_keys VALUES(?,?,?)", v.id, pub[:], seal(key, priv[:], "inbox:"+v.id))
	return err
}

func (v *Vault) enqueue(source string) (Decision, error) {
	a, err := action.Parse(source)
	if err != nil {
		return Decision{}, err
	}
	var pub []byte
	err = v.db.QueryRow("SELECT public FROM inbox_keys WHERE id=?", v.id).Scan(&pub)
	if errors.Is(err, sql.ErrNoRows) {
		return Decision{}, errors.New("owner must unlock once after upgrade to initialize offline requests")
	}
	if err != nil || len(pub) != 32 {
		return Decision{}, errors.New("request inbox unavailable")
	}
	msg, err := box.SealAnonymous(nil, []byte(source), (*[32]byte)(pub), rand.Reader)
	if err != nil {
		return Decision{}, err
	}
	result, err := v.db.Exec("INSERT INTO inbox(message) SELECT ? WHERE (SELECT count(*) FROM inbox)<32", msg)
	if err != nil {
		return Decision{}, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return Decision{}, errors.New("locked inbox full; owner must unlock")
	}
	return pending(a, source), nil
}

func (v *Vault) drain(key []byte) error {
	var last int64
	if err := v.db.QueryRow("SELECT coalesce(max(seq),0) FROM inbox").Scan(&last); err != nil || last == 0 {
		return err
	}
	var pub, wrapped []byte
	if err := v.db.QueryRow("SELECT public,wrapped FROM inbox_keys WHERE id=?", v.id).Scan(&pub, &wrapped); err != nil {
		return err
	}
	priv, err := unseal(key, wrapped, "inbox:"+v.id)
	if err != nil || len(priv) != 32 || len(pub) != 32 {
		return errors.New("request inbox unavailable")
	}
	defer clear(priv)
	// The high-water mark is committed with the approvals so concurrent
	// readers or a crash before cleanup cannot replay a revoked request.
	err = v.change(key, func(s *State) error {
		if s.InboxThrough >= last {
			return nil
		}
		rows, err := v.db.Query("SELECT seq,message FROM inbox WHERE seq>? AND seq<=? ORDER BY seq", s.InboxThrough, last)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var seq int64
			var msg []byte
			if err = rows.Scan(&seq, &msg); err != nil {
				return err
			}
			s.InboxThrough = seq
			raw, ok := box.OpenAnonymous(nil, msg, (*[32]byte)(pub), (*[32]byte)(priv))
			src := string(raw)
			clear(raw)
			a, err := action.Parse(src)
			if !ok || err != nil {
				s.record("action.request.invalid", "inbox")
				continue
			}
			// Anonymous sealed proposals cannot assert a user or role.
			if s.Access != nil {
				s.auditAction("action.request.rejected", a.Name, "", pending(a, src).Digest)
				continue
			}
			_, existed := s.Actions[a.Name]
			if d, err := s.request(a, src, false); err != nil {
				s.auditAction("action.request.rejected", a.Name, "", d.Digest)
			} else if !existed {
				// No authenticated request to expire. Keep it as an owner draft.
				s.Actions[a.Name] = Binding{Source: src}
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	_, err = v.db.Exec("DELETE FROM inbox WHERE seq<=?", last)
	return err
}
