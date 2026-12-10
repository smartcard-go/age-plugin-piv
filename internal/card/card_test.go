package card

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// setKey puts a new key of alg in slot of c, with its certificate.
func setKey(t *testing.T, c *pivtest.Card, slot piv.Slot, alg piv.Algorithm) *ecdh.PrivateKey {
	t.Helper()
	key, _ := c.GenerateKey(slot, alg)
	e, err := key.(*ecdsa.PrivateKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func insert(svc *pcsctest.Service, reader pcsc.Reader, c *pivtest.Card) {
	svc.AddReader(reader, &pcsctest.Card{ATR: "\x3B\xFD", Respond: c.Respond})
}

// Keys are the P-256 key management keys with certificates, on every PIV
// card in a reader.
func TestKeys(t *testing.T) {
	svc := pcsctest.Use(t)
	c := pivtest.NewCard()
	km := setKey(t, c, piv.SlotKeyManagement, piv.ECCP256)
	setKey(t, c, piv.SlotAuthentication, piv.ECCP256) // not for key establishment
	retired, _ := piv.RetiredSlot(1)
	setKey(t, c, retired, piv.ECCP384) // not age's curve
	retired2, _ := piv.RetiredSlot(2)
	r2 := setKey(t, c, retired2, piv.ECCP256)
	insert(svc, "Reader 0", c)
	svc.AddReader("Reader 1", nil) // empty
	svc.AddReader("Reader 2", &pcsctest.Card{ATR: "\x3B\x00", Respond: func([]byte) ([]byte, error) {
		return []byte{0x6A, 0x82}, nil // no PIV application
	}})

	keys, err := Keys(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].Slot != piv.SlotKeyManagement || keys[1].Slot != retired2 ||
		!keys[0].Public.Equal(km.PublicKey()) || !keys[1].Public.Equal(r2.PublicKey()) ||
		keys[0].Reader != "Reader 0" {
		t.Errorf("Keys = %+v", keys)
	}
	if keys, err := Keys(t.Context(), "Reader 1"); err != nil || len(keys) != 0 {
		t.Errorf("Keys in Reader 1 = %+v, %v", keys, err)
	}
}

func TestKeysWithoutReaders(t *testing.T) {
	pcsctest.Use(t)
	if keys, err := Keys(t.Context(), ""); err != nil || len(keys) != 0 {
		t.Errorf("Keys = %+v, %v", keys, err)
	}
}

// Agree finds the card that holds the key, asks for the PIN it wants, and
// agrees the secret on it.
func TestAgree(t *testing.T) {
	svc := pcsctest.Use(t)
	other := pivtest.NewCard()
	setKey(t, other, piv.SlotKeyManagement, piv.ECCP256)
	insert(svc, "Reader 0", other)
	c := pivtest.NewCard()
	key := setKey(t, c, piv.SlotKeyManagement, piv.ECCP256)
	insert(svc, "Reader 1", c)

	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var asked []pcsc.Reader
	z, err := Agree(t.Context(), piv.SlotKeyManagement, key.PublicKey(), peer.PublicKey(), func(r pcsc.Reader, ref piv.Reference) ([]byte, error) {
		asked = append(asked, r)
		if ref != piv.ApplicationPIN {
			t.Errorf("asked for the %v", ref)
		}
		return []byte("123456"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want, err := key.ECDH(peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if string(z) != string(want) || len(asked) != 1 || asked[0] != "Reader 1" {
		t.Errorf("agreed %x, asking %v, want %x", z, asked, want)
	}
}

func TestAgreeRefused(t *testing.T) {
	svc := pcsctest.Use(t)
	c := pivtest.NewCard()
	key := setKey(t, c, piv.SlotKeyManagement, piv.ECCP256)
	insert(svc, "Reader 0", c)
	_, err := Agree(t.Context(), piv.SlotKeyManagement, key.PublicKey(), key.PublicKey(), func(pcsc.Reader, piv.Reference) ([]byte, error) {
		return []byte("000000"), nil
	})
	if status, ok := piv.VerificationStatusOf(err); !ok || status.Retries != 2 {
		t.Errorf("a wrong PIN: %v", err)
	}
	cancel := errors.New("cancelled")
	if _, err := Agree(t.Context(), piv.SlotKeyManagement, key.PublicKey(), key.PublicKey(), func(pcsc.Reader, piv.Reference) ([]byte, error) {
		return nil, cancel
	}); !errors.Is(err, cancel) {
		t.Errorf("no PIN: %v", err)
	}
}

// A key no card holds is not found, and no PIN is asked for.
func TestAgreeNotFound(t *testing.T) {
	svc := pcsctest.Use(t)
	c := pivtest.NewCard()
	setKey(t, c, piv.SlotKeyManagement, piv.ECCP256)
	insert(svc, "Reader 0", c)
	elsewhere, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	retired, _ := piv.RetiredSlot(1)
	for _, slot := range []piv.Slot{piv.SlotKeyManagement, retired} {
		if _, err := Agree(t.Context(), slot, elsewhere.PublicKey(), elsewhere.PublicKey(), func(pcsc.Reader, piv.Reference) ([]byte, error) {
			t.Error("a PIN was asked for")
			return nil, nil
		}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v", slot, err)
		}
	}
}
