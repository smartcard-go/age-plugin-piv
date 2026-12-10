// Package card finds the keys age can use on the PIV cards in the computer's
// readers, and agrees secrets with them on the card.
//
// A key age can use is one that establishes keys, in slot 9D or a retired key
// management slot, 82 to 95, on P-256. SP 800-73-5 has no command that reads a
// public key, so a key is known by the certificate in its slot, which reading
// needs no PIN.
package card

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
)

// ErrNotFound is a key that no card in a reader holds.
var ErrNotFound = errors.New("no card in a reader holds the key")

// Key is a P-256 key that establishes keys, on a PIV card.
type Key struct {
	Reader      pcsc.Reader
	Slot        piv.Slot
	Public      *ecdh.PublicKey
	Certificate *x509.Certificate
}

// Keys lists the keys age can use on the cards in the readers whose names
// hold reader, or in every reader where it is empty. A reader without a card,
// or with a card without a PIV application, has none.
func Keys(ctx context.Context, reader string) ([]Key, error) {
	rs, err := readers(reader)
	if err != nil {
		return nil, err
	}
	var keys []Key
	for _, r := range rs {
		found, err := keysIn(ctx, r)
		if err != nil {
			return nil, err
		}
		keys = append(keys, found...)
	}
	return keys, nil
}

func keysIn(ctx context.Context, r pcsc.Reader) ([]Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := open(ctx, r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	defer s.close()
	keys, err := s.do(ctx, func(card *piv.Card) ([]Key, error) {
		var keys []Key
		for slot := range piv.KeyEstablishmentSlots() {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if pub, cert, err := certified(ctx, card, slot); err == nil {
				keys = append(keys, Key{Reader: r, Slot: slot, Public: pub, Certificate: cert})
			}
		}
		return keys, nil
	})
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return keys, nil
}

// PIN is the PIN ref of the card in reader, asked for when the card wants it.
type PIN func(reader pcsc.Reader, ref piv.Reference) ([]byte, error)

// Agree is the shared secret Z of peer and the key in slot whose public key is
// public, on whichever card in the readers holds it: [ErrNotFound] where none
// does. The card is asked first without a PIN, as a key whose PIN is verified
// already, or that needs none, wants none; where it wants one, pin is asked
// for it between two transactions, so that none is held while a person types.
// A PIN verified here is not left verified: the card is reset after.
func Agree(ctx context.Context, slot piv.Slot, public, peer *ecdh.PublicKey, pin PIN) ([]byte, error) {
	rs, err := readers("")
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		z, err := agreeIn(ctx, r, slot, public, peer, pin)
		if !errors.Is(err, ErrNotFound) {
			return z, err
		}
	}
	return nil, ErrNotFound
}

// errPIN is the card wanting a PIN, between agreeIn's transactions.
var errPIN = errors.New("the card wants the PIN")

func agreeIn(ctx context.Context, r pcsc.Reader, slot piv.Slot, public, peer *ecdh.PublicKey, pin PIN) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := open(ctx, r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, pcsc.ErrNoService) {
			return nil, err
		}
		return nil, ErrNotFound
	}
	defer s.close()
	var ref piv.Reference
	z, err := s.do(ctx, func(card *piv.Card) ([]byte, error) {
		key, err := find(ctx, card, slot, public)
		if err != nil {
			return nil, err
		}
		z, err := key.ECDH(ctx, peer)
		if errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
			ref, err = card.PrimaryPIN(ctx)
			return nil, cmp.Or(err, errPIN)
		}
		return z, err
	})
	if !errors.Is(err, errPIN) {
		return z, err
	}
	value, err := pin(r, ref)
	defer clear(value)
	if err != nil {
		return nil, err
	}
	return s.do(ctx, func(card *piv.Card) ([]byte, error) {
		key, err := find(ctx, card, slot, public)
		if err != nil {
			return nil, err
		}
		if err := card.Verify(ctx, ref, value); err != nil {
			return nil, err
		}
		return key.ECDH(ctx, peer)
	}, pcsc.EndWith(pcsc.Reset))
}

// session is a connection to the card in a reader.
type session struct{ conn *pcsc.Conn }

func open(ctx context.Context, r pcsc.Reader) (session, error) {
	conn, err := r.Connect(ctx)
	return session{conn}, err
}

func (s session) close() { _ = s.conn.Close() }

// do runs work on the card's PIV application, selected in a transaction of
// its own: [ErrNotFound] where the card has none.
func (s session) do[T any](ctx context.Context, work func(*piv.Card) (T, error), opts ...pcsc.TxOption) (T, error) {
	return s.conn.Do(ctx, func(tx *pcsc.Tx) (T, error) {
		card, err := piv.Select(ctx, tx)
		if err != nil {
			var zero T
			if ctx.Err() != nil {
				return zero, err
			}
			return zero, fmt.Errorf("%w: %s has no PIV application: %w", ErrNotFound, s.conn.Reader(), err)
		}
		return work(card)
	}, opts...)
}

// find is the key in slot, where its public key is public: [ErrNotFound]
// where the card holds another.
func find(ctx context.Context, card *piv.Card, slot piv.Slot, public *ecdh.PublicKey) (*piv.Key, error) {
	pub, cert, err := certified(ctx, card, slot)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(public) {
		return nil, ErrNotFound
	}
	return card.KeyFor(slot, cert.PublicKey)
}

// certified is the P-256 key in slot, as its certificate has it, and the
// certificate: [ErrNotFound] where the slot has none, or another kind of key.
func certified(ctx context.Context, card *piv.Card, slot piv.Slot) (*ecdh.PublicKey, *x509.Certificate, error) {
	cert, err := card.Certificate(ctx, slot)
	if errors.Is(err, iso7816.ErrFileNotFound) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, ErrNotFound
	}
	k, err := pub.ECDH()
	if err != nil || k.Curve() != ecdh.P256() {
		return nil, nil, ErrNotFound
	}
	return k, cert, nil
}

// readers are the readers whose names hold name: none, not an error, where no
// reader is attached.
func readers(name string) ([]pcsc.Reader, error) {
	all, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rs []pcsc.Reader
	for _, r := range all {
		if strings.Contains(string(r), name) {
			rs = append(rs, r)
		}
	}
	return rs, nil
}
