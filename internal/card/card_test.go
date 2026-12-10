package card

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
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

func insertCounted(svc *pcsctest.Service, reader pcsc.Reader, c *pivtest.Card, count *atomic.Int64) {
	svc.AddReader(reader, &pcsctest.Card{
		ATR: "\x3B\xFD",
		Respond: func(apdu []byte) ([]byte, error) {
			count.Add(1)
			return c.Respond(apdu)
		},
	})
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

func TestKeysReaderMatching(t *testing.T) {
	svc := pcsctest.Use(t)

	// Non-empty selector with zero attached readers returns ErrNoCard.
	if _, err := Keys(t.Context(), "yubikey"); !errors.Is(err, clierr.ErrNoCard) || clierr.ExitCode(err) != clierr.ExitNoCard {
		t.Fatalf("Keys with no readers = %v (exit %d), want ErrNoCard", err, clierr.ExitCode(err))
	}

	c0 := pivtest.NewCard()
	k0 := setKey(t, c0, piv.SlotKeyManagement, piv.ECCP256)
	c1 := pivtest.NewCard()
	k1 := setKey(t, c1, piv.SlotKeyManagement, piv.ECCP256)
	c2 := pivtest.NewCard()
	k2 := setKey(t, c2, piv.SlotKeyManagement, piv.ECCP256)

	insert(svc, "Yubico YubiKey 00 00", c0)
	insert(svc, "Generic PIV Reader 01", c1)
	insert(svc, "Generic PIV Reader 01 Extra", c2)

	// Exact match wins over prefix-matching sibling reader.
	keys, err := Keys(t.Context(), "Generic PIV Reader 01")
	if err != nil || len(keys) != 1 || !keys[0].Public.Equal(k1.PublicKey()) {
		t.Fatalf("exact match = %+v, %v", keys, err)
	}

	// Case-insensitive substring with surrounding whitespace.
	keys, err = Keys(t.Context(), "  yubikey  ")
	if err != nil || len(keys) != 1 || !keys[0].Public.Equal(k0.PublicKey()) {
		t.Fatalf("substring match = %+v, %v", keys, err)
	}

	// 0-based numeric index.
	keys, err = Keys(t.Context(), "2")
	if err != nil || len(keys) != 1 || !keys[0].Public.Equal(k2.PublicKey()) {
		t.Fatalf("index match = %+v, %v", keys, err)
	}

	// Out-of-range and negative numeric indices return UsageError with valid range.
	for _, sel := range []string{"5", "-1"} {
		_, err := Keys(t.Context(), sel)
		if clierr.ExitCode(err) != clierr.ExitUsage || !strings.Contains(err.Error(), "0..2") {
			t.Errorf("Keys(%q) = %v (exit %d), want usage error with 0..2", sel, err, clierr.ExitCode(err))
		}
	}

	// Unknown reader name returns UsageError.
	if _, err := Keys(t.Context(), "nonexistent"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("Keys(nonexistent) = %v (exit %d), want ExitUsage", err, clierr.ExitCode(err))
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

func TestAgreeInReaderScoping(t *testing.T) {
	svc := pcsctest.Use(t)
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pinFn := func(pcsc.Reader, piv.Reference) ([]byte, error) {
		return []byte("123456"), nil
	}

	c0 := pivtest.NewCard()
	k0 := setKey(t, c0, piv.SlotKeyManagement, piv.ECCP256)
	c1 := pivtest.NewCard()
	k1 := setKey(t, c1, piv.SlotKeyManagement, piv.ECCP256)

	// No readers attached: non-strict AgreeIn returns ErrNotFound.
	if _, err := AgreeIn(t.Context(), "Reader 1", piv.SlotKeyManagement, k1.PublicKey(), peer.PublicKey(), pinFn); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AgreeIn with no readers = %v, want ErrNotFound", err)
	}

	var apdus0, apdus1 atomic.Int64
	insertCounted(svc, "Reader 0", c0, &apdus0)
	insertCounted(svc, "Reader 1", c1, &apdus1)

	want1, err := k1.ECDH(peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	// Exact name, case-insensitive substring, and 0-based index all reach Reader 1
	// without sending a single APDU to Reader 0.
	for _, selector := range []string{"Reader 1", "reader 1", "1"} {
		z, err := AgreeIn(t.Context(), selector, piv.SlotKeyManagement, k1.PublicKey(), peer.PublicKey(), pinFn)
		if err != nil {
			t.Fatalf("AgreeIn(%q): %v", selector, err)
		}
		if string(z) != string(want1) {
			t.Fatalf("AgreeIn(%q) secret mismatch", selector)
		}
		if got := apdus0.Load(); got != 0 {
			t.Fatalf("AgreeIn(%q) sent %d APDUs to non-matching Reader 0, want 0", selector, got)
		}
	}
	if apdus1.Load() == 0 {
		t.Fatal("expected APDUs on Reader 1")
	}

	// Searching for k0 (which lives in Reader 0) while scoped to Reader 1
	// returns ErrNotFound and still never touches Reader 0.
	if _, err := AgreeIn(t.Context(), "Reader 1", piv.SlotKeyManagement, k0.PublicKey(), peer.PublicKey(), pinFn); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AgreeIn for k0 scoped to Reader 1 = %v, want ErrNotFound", err)
	}
	if got := apdus0.Load(); got != 0 {
		t.Fatalf("AgreeIn sent %d APDUs to non-matching Reader 0, want 0", got)
	}

	// Scoped to a reader that is not currently attached returns ErrNotFound without touching any reader.
	before1 := apdus1.Load()
	if _, err := AgreeIn(t.Context(), "Missing Reader", piv.SlotKeyManagement, k1.PublicKey(), peer.PublicKey(), pinFn); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AgreeIn for Missing Reader = %v, want ErrNotFound", err)
	}
	if apdus0.Load() != 0 || apdus1.Load() != before1 {
		t.Fatalf("AgreeIn(Missing Reader) touched attached readers: apdus0=%d, apdus1 delta=%d", apdus0.Load(), apdus1.Load()-before1)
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
