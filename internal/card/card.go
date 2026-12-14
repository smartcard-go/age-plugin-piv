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
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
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

// Keys lists the keys age can use on the cards in the readers matching reader
// (by exact name, 0-based numeric index, or case-insensitive substring), or in
// every reader when reader is empty. A reader without a card, or with a card
// without a PIV application, has none.
func Keys(ctx context.Context, reader string) ([]Key, error) {
	rs, err := readers(ctx, reader, true)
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
	conn, err := r.Connect(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	defer func() { _ = conn.Close() }()

	keys, err := piv.Do(ctx, conn, func(c *piv.Card) ([]Key, error) {
		var keys []Key
		for slot := range piv.KeyEstablishmentSlots() {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if pub, cert, err := certified(ctx, c, slot); err == nil {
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
// for it with no connection or transaction held, so the card is never locked
// while a person types. A PIN verified here is not left verified: the card is
// reset after.
func Agree(ctx context.Context, slot piv.Slot, public, peer *ecdh.PublicKey, pin PIN) ([]byte, error) {
	return AgreeIn(ctx, "", slot, public, peer, pin)
}

// AgreeIn behaves like [Agree], but when reader is non-empty it only connects
// to readers matching reader (by exact name, 0-based numeric index, or
// case-insensitive substring) and ignores all other readers. When no matching
// reader is currently attached, AgreeIn returns [ErrNotFound] so the caller
// can prompt to insert the card.
func AgreeIn(ctx context.Context, reader string, slot piv.Slot, public, peer *ecdh.PublicKey, pin PIN) ([]byte, error) {
	rs, err := readers(ctx, reader, false)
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
	z, ref, err := tryAgree(ctx, r, slot, public, peer)
	if !errors.Is(err, errPIN) {
		return z, err
	}
	value, err := pin(r, ref)
	defer clear(value)
	if err != nil {
		return nil, err
	}
	conn, err := connectForAgree(ctx, r, pcsc.WithEndDisposition(pcsc.Reset), pcsc.WithCloseDisposition(pcsc.Reset))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	return doPIV(ctx, conn, func(c *piv.Card) ([]byte, error) {
		key, err := find(ctx, c, slot, public)
		if err != nil {
			return nil, err
		}
		if err := c.VerifyPIN(ctx, ref, value); err != nil {
			return nil, err
		}
		return key.ECDH(ctx, peer)
	})
}

func tryAgree(ctx context.Context, r pcsc.Reader, slot piv.Slot, public, peer *ecdh.PublicKey) ([]byte, piv.Reference, error) {
	conn, err := connectForAgree(ctx, r)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = conn.Close() }()

	var ref piv.Reference
	z, err := doPIV(ctx, conn, func(c *piv.Card) ([]byte, error) {
		key, err := find(ctx, c, slot, public)
		if err != nil {
			return nil, err
		}
		z, err := key.ECDH(ctx, peer)
		if errors.Is(err, piv.ErrSecurityNotSatisfied) {
			ref, err = c.PrimaryPIN(ctx)
			return nil, cmp.Or(err, errPIN)
		}
		return z, err
	})
	return z, ref, err
}

func connectForAgree(ctx context.Context, r pcsc.Reader, opts ...pcsc.Option) (*pcsc.Conn, error) {
	conn, err := r.Connect(ctx, opts...)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, pcsc.ErrNoService) {
		return nil, err
	}
	return nil, ErrNotFound
}

// doPIV runs work on conn via piv.Do, classifying missing PIV applets as
// ErrNotFound while preserving context cancellation.
func doPIV[T any](ctx context.Context, conn *pcsc.Conn, work func(*piv.Card) (T, error)) (T, error) {
	ran := false
	v, err := piv.Do(ctx, conn, func(c *piv.Card) (T, error) {
		ran = true
		return work(c)
	})
	if err != nil && !ran {
		var zero T
		if ctx.Err() != nil {
			return zero, err
		}
		return zero, fmt.Errorf("%w: %s has no PIV application: %w", ErrNotFound, conn.Reader(), err)
	}
	return v, err
}

// find is the key in slot, where its public key is public: [ErrNotFound]
// where the card holds another.
func find(ctx context.Context, c *piv.Card, slot piv.Slot, public *ecdh.PublicKey) (*piv.Key, error) {
	pub, cert, err := certified(ctx, c, slot)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(public) {
		return nil, ErrNotFound
	}
	return c.KeyFor(slot, cert.PublicKey)
}

// certified is the P-256 key in slot, as its certificate has it, and the
// certificate: [ErrNotFound] where the slot has none, or another kind of key.
func certified(ctx context.Context, c *piv.Card, slot piv.Slot) (*ecdh.PublicKey, *x509.Certificate, error) {
	cert, err := c.Certificate(ctx, slot)
	if errors.Is(err, piv.ErrNotFound) {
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

// readers returns the readers matching selector (exact name, 0-based numeric
// index, or case-insensitive substring), or every attached reader when selector
// is empty. When strict is true and selector is non-empty, having no attached
// readers returns [clierr.ErrNoCard] and matching zero readers returns a
// [clierr.UsageError].
func readers(ctx context.Context, selector string, strict bool) ([]pcsc.Reader, error) {
	selector = strings.TrimSpace(selector)
	all, err := pcsc.ReadersContext(ctx)
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		all = nil
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if selector == "" {
		return all, nil
	}
	if len(all) == 0 {
		if strict {
			return nil, clierr.Explain("no smartcard readers attached", clierr.ErrNoCard)
		}
		return nil, nil
	}
	for _, r := range all {
		if string(r) == selector {
			return []pcsc.Reader{r}, nil
		}
	}
	var rs []pcsc.Reader
	for i, r := range all {
		if cobrax.MatchReader(string(r), selector, i) {
			rs = append(rs, r)
		}
	}
	if len(rs) == 0 && strict {
		if i, err := strconv.Atoi(selector); err == nil {
			return nil, clierr.Usage("no reader %d (valid range: 0..%d)", i, len(all)-1)
		}
		return nil, clierr.Usage("no reader matches %q", selector)
	}
	return rs, nil
}
