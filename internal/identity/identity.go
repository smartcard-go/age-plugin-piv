// Package identity is age's side of a key on a PIV card: the
// AGE-PLUGIN-PIV-1… identity that names it, its recipient, and the decryption
// of what is encrypted to it, with the key agreement done on the card.
//
// The recipient is age's own tagged P-256 recipient, age1tag1…, which age 1.3
// and later encrypts to without the plugin. Its stanza seals the file key with
// HPKE, DHKEM(P-256, HKDF-SHA256) with HKDF-SHA256 and ChaCha20-Poly1305, and
// carries a 4-byte tag of the recipient and the encapsulated key, which tells
// the stanzas that are the key's from the rest without the card. age 1.4
// writes p256tagv2 stanzas, whose tag hashes all of the recipient; age 1.3
// wrote p256tag, whose tag let files to the same recipient be linked. Both
// are read.
//
// A PIV card has no ML-KEM, so its recipient cannot be age's post-quantum
// hybrid, age1tagpq1…, and age warns that a file encrypted to it alone could
// be decrypted by a future quantum computer.
package identity

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/subtle"
	"encoding"
	"encoding/base64"
	"errors"
	"fmt"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"github.com/smartcard-go/piv"
)

// Name is the plugin's name: the program is age-plugin-piv, and identities
// AGE-PLUGIN-PIV-1….
const Name = "piv"

// version is the first byte of an identity's data, which says how the rest is
// laid out: the slot, then the public key, uncompressed.
const version = 1

const (
	tagSize    = 4
	encSize    = 1 + 32 + 32     // an uncompressed P-256 point
	sealedSize = 16 + 16         // the file key, and the AEAD's tag
	dataSize   = 1 + 1 + encSize // version, slot, public key
)

// Identity is a key on a PIV card, by the slot it is in and its public key:
// any card that holds the key will do. Its zero value is for UnmarshalBinary.
type Identity struct {
	slot      piv.Slot
	public    *ecdh.PublicKey
	recipient *tag.Recipient
}

var (
	_ encoding.BinaryAppender    = (*Identity)(nil)
	_ encoding.BinaryUnmarshaler = (*Identity)(nil)
)

// New is the identity of the key in slot whose public key is public: a key
// that establishes keys, on P-256.
func New(slot piv.Slot, public *ecdh.PublicKey) (*Identity, error) {
	if !slot.KeyEstablishment() {
		return nil, fmt.Errorf("%v establishes no keys: age needs 9D or a retired key management slot, 82 to 95", slot)
	}
	if public == nil || public.Curve() != ecdh.P256() {
		return nil, errors.New("age needs a P-256 key")
	}
	b := public.Bytes() // 04 || X || Y
	// Deprecated for not being post-quantum, which a PIV card's key cannot be.
	r, err := tag.NewClassicRecipient(append([]byte{0x02 | b[len(b)-1]&1}, b[1:1+32]...)) //nolint:staticcheck // as above
	if err != nil {
		return nil, err
	}
	return &Identity{slot: slot, public: public, recipient: r}, nil
}

// Slot is the slot the key is in.
func (id *Identity) Slot() piv.Slot { return id.slot }

// Public is the key's public key.
func (id *Identity) Public() *ecdh.PublicKey { return id.public }

// Recipient is the key's recipient, age1tag1….
func (id *Identity) Recipient() *tag.Recipient { return id.recipient }

// AppendBinary appends the identity's data: what AGE-PLUGIN-PIV-1… encodes.
func (id *Identity) AppendBinary(b []byte) ([]byte, error) {
	if id == nil || id.public == nil {
		return nil, errors.New("an identity with no public key")
	}
	return append(append(b, version, byte(id.slot)), id.public.Bytes()...), nil
}

// UnmarshalBinary reads the identity's data, AGE-PLUGIN-PIV-1… decoded.
func (id *Identity) UnmarshalBinary(data []byte) error {
	if len(data) != dataSize || data[0] != version {
		return errors.New("not an identity of this plugin's")
	}
	pub, err := ecdh.P256().NewPublicKey(data[2:])
	if err != nil {
		return fmt.Errorf("the identity's public key: %w", err)
	}
	parsed, err := New(piv.Slot(data[1]), pub)
	if err != nil {
		return err
	}
	*id = *parsed
	return nil
}

// String is the identity as age reads it: AGE-PLUGIN-PIV-1….
func (id *Identity) String() string {
	data, err := id.AppendBinary(nil)
	if err != nil {
		return ""
	}
	return plugin.EncodeIdentity(Name, data)
}

// Agree is the shared secret of the key and peer, as the card computes it.
type Agree func(peer *ecdh.PublicKey) ([]byte, error)

// Unwrapper is the identity as age decrypts with it, agree doing the key
// agreement. agree is called only for a stanza whose tag is the key's: once
// for a file, unless another recipient's stanza has the same tag.
func (id *Identity) Unwrapper(agree Agree) age.Identity {
	return unwrapper{id, agree}
}

type unwrapper struct {
	id    *Identity
	agree Agree
}

// b64 is the base64 of age's stanza arguments: unpadded, and strict, so that
// only the one spelling of a value is read.
var b64 = base64.RawStdEncoding.Strict()

// Unwrap is the file key, from the first p256tagv2 or p256tag stanza that is
// the key's.
func (u unwrapper) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	for _, s := range stanzas {
		var tagOf func(enc []byte) ([]byte, error)
		switch s.Type {
		case "p256tagv2":
			tagOf = u.id.recipient.TagV2
		case "p256tag":
			tagOf = u.id.recipient.Tag
		default:
			continue
		}
		if fileKey, err := u.unwrap(s, tagOf); !errors.Is(err, age.ErrIncorrectIdentity) {
			return fileKey, err
		}
	}
	return nil, age.ErrIncorrectIdentity
}

// unwrap opens s, whose tag tagOf computes.
func (u unwrapper) unwrap(s *age.Stanza, tagOf func(enc []byte) ([]byte, error)) ([]byte, error) {
	if len(s.Args) != 2 {
		return nil, fmt.Errorf("a %s stanza without two arguments", s.Type)
	}
	t, err := b64.DecodeString(s.Args[0])
	if err != nil || len(t) != tagSize {
		return nil, fmt.Errorf("a %s stanza's tag is malformed", s.Type)
	}
	enc, err := b64.DecodeString(s.Args[1])
	if err != nil || len(enc) != encSize {
		return nil, fmt.Errorf("a %s stanza's encapsulated key is malformed", s.Type)
	}
	if len(s.Body) != sealedSize {
		return nil, fmt.Errorf("a %s stanza's file key is malformed", s.Type)
	}
	want, err := tagOf(enc)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(t, want[:tagSize]) != 1 {
		return nil, age.ErrIncorrectIdentity
	}
	// A point off the curve is the stanza's fault, not the card's.
	if _, err := ecdh.P256().NewPublicKey(enc); err != nil {
		return nil, fmt.Errorf("a %s stanza's encapsulated key: %w", s.Type, err)
	}
	k := &cardKey{public: u.id.public, agree: u.agree}
	kem, err := hpke.NewDHKEMPrivateKey(k)
	if err != nil {
		return nil, err
	}
	// HPKE's info is the stanza's label: age-encryption.org/p256tagv2, say.
	r, err := hpke.NewRecipient(enc, kem, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/"+s.Type))
	if k.err != nil {
		return nil, k.err // the card's, as it said it
	}
	if err != nil {
		return nil, err
	}
	fileKey, err := r.Open(nil, s.Body)
	if err != nil {
		// A tag is four bytes: another recipient's can be the same.
		return nil, age.ErrIncorrectIdentity
	}
	return fileKey, nil
}

// cardKey is the key HPKE decapsulates with: its public key, and the card's
// key agreement, whose failure it keeps as it was.
type cardKey struct {
	public *ecdh.PublicKey
	agree  Agree
	err    error
}

var _ ecdh.KeyExchanger = (*cardKey)(nil)

func (k *cardKey) PublicKey() *ecdh.PublicKey { return k.public }
func (k *cardKey) Curve() ecdh.Curve          { return k.public.Curve() }

func (k *cardKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	z, err := k.agree(peer)
	k.err = err
	return z, err
}
