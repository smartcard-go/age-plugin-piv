package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"github.com/smartcard-go/piv"
)

func newIdentity(t *testing.T, slot piv.Slot) (*Identity, *ecdh.PrivateKey) {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := New(slot, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return id, key
}

// What age encrypts to the recipient, with no plugin, decrypts with the key
// agreement done by agree: once.
func TestRoundTrip(t *testing.T) {
	id, key := newIdentity(t, piv.SlotKeyManagement)
	r := id.Recipient()
	_, err := tag.ParseRecipient(r.String()) //nolint:staticcheck // a card's key is P-256, never post-quantum
	if err != nil || !strings.HasPrefix(r.String(), "age1tag1") {
		t.Fatalf("recipient %s: %v", r, err)
	}
	var file bytes.Buffer
	w, err := age.Encrypt(&file, r)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("a secret"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	calls := 0
	u := id.Unwrapper(func(peer *ecdh.PublicKey) ([]byte, error) {
		calls++
		return key.ECDH(peer)
	})
	out, err := age.Decrypt(&file, u)
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := got.ReadFrom(out); err != nil {
		t.Fatal(err)
	}
	if got.String() != "a secret" || calls != 1 {
		t.Errorf("decrypted %q with %d key agreements", got.String(), calls)
	}
}

// age 1.4 writes p256tagv2 stanzas; a p256tag stanza of age 1.3's, whose
// tag and HPKE label differ, decrypts as well.
func TestStanzaVersions(t *testing.T) {
	id, key := newIdentity(t, piv.SlotKeyManagement)
	stanzas, err := id.Recipient().Wrap(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	if len(stanzas) != 1 || stanzas[0].Type != "p256tagv2" {
		t.Fatalf("age writes %+v", stanzas)
	}

	fileKey := []byte("sixteen byte key")
	pk, err := hpke.NewDHKEMPublicKey(id.Public())
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/p256tag"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sender.Seal(nil, fileKey)
	if err != nil {
		t.Fatal(err)
	}
	tg, err := id.Recipient().Tag(enc)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &age.Stanza{Type: "p256tag", Args: []string{b64.EncodeToString(tg[:tagSize]), b64.EncodeToString(enc)}, Body: sealed}
	got, err := id.Unwrapper(key.ECDH).Unwrap([]*age.Stanza{legacy})
	if err != nil || string(got) != string(fileKey) {
		t.Errorf("a p256tag stanza: %q, %v", got, err)
	}
	// Its tag is no p256tagv2 stanza's.
	legacy.Type = "p256tagv2"
	if _, err := id.Unwrapper(key.ECDH).Unwrap([]*age.Stanza{legacy}); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Errorf("a p256tag stanza called p256tagv2: %v", err)
	}
}

// A stanza of another recipient's is passed over by its tag: the card is
// never asked.
func TestAnotherRecipient(t *testing.T) {
	id, _ := newIdentity(t, piv.SlotKeyManagement)
	other, _ := newIdentity(t, piv.SlotKeyManagement)
	stanzas, err := other.Recipient().Wrap(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	x, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	more, err := x.Recipient().Wrap(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	u := id.Unwrapper(func(*ecdh.PublicKey) ([]byte, error) {
		t.Error("the card was asked")
		return nil, errors.New("no")
	})
	if _, err := u.Unwrap(append(stanzas, more...)); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Errorf("another recipient's stanzas: %v", err)
	}
}

// The card's failure is the card's, as it said it: a PIN refused, or a
// card skipped, which lets age try its other identities.
func TestAgreeFails(t *testing.T) {
	id, _ := newIdentity(t, piv.SlotKeyManagement)
	stanzas, err := id.Recipient().Wrap(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []error{errors.New("the PIN was refused"), age.ErrIncorrectIdentity} {
		u := id.Unwrapper(func(*ecdh.PublicKey) ([]byte, error) { return nil, want })
		if _, err := u.Unwrap(stanzas); !errors.Is(err, want) {
			t.Errorf("Unwrap = %v, want %v", err, want)
		}
	}
}

func TestMalformedStanza(t *testing.T) {
	id, _ := newIdentity(t, piv.SlotKeyManagement)
	stanzas, err := id.Recipient().Wrap(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	u := id.Unwrapper(func(*ecdh.PublicKey) ([]byte, error) { return nil, errors.New("not reached") })
	for name, change := range map[string]func(*age.Stanza){
		"one argument": func(s *age.Stanza) { s.Args = s.Args[:1] },
		"a long tag":   func(s *age.Stanza) { s.Args[0] += "AA" },
		"a short body": func(s *age.Stanza) { s.Body = s.Body[1:] },
	} {
		s := *stanzas[0]
		s.Args = append([]string(nil), s.Args...)
		change(&s)
		if _, err := u.Unwrap([]*age.Stanza{&s}); err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEncoding(t *testing.T) {
	retired, _ := piv.RetiredSlot(3)
	id, _ := newIdentity(t, retired)
	s := id.String()
	name, data, err := plugin.ParseIdentity(s)
	if err != nil || name != Name || !strings.HasPrefix(s, "AGE-PLUGIN-PIV-1") {
		t.Fatalf("%s: %q, %v", s, name, err)
	}
	var got Identity
	if err := got.UnmarshalBinary(data); err != nil || got.Slot() != retired || !got.Public().Equal(id.Public()) ||
		got.Recipient().String() != id.Recipient().String() {
		t.Fatalf("UnmarshalBinary = %+v, %v", got, err)
	}

	bad := map[string][]byte{
		"empty":         nil,
		"short":         data[:len(data)-1],
		"version 2":     append([]byte{2}, data[1:]...),
		"slot 9A":       append([]byte{version, byte(piv.SlotAuthentication)}, data[2:]...),
		"off the curve": append(data[:2:2], make([]byte, encSize)...),
	}
	for name, data := range bad {
		var id Identity
		if err := id.UnmarshalBinary(data); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(piv.SlotKeyManagement, p384.PublicKey()); err == nil {
		t.Error("a P-384 key")
	}
}
