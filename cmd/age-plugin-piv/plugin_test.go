package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/age-plugin-piv/internal/identity"
)

// newCard is a PIV card with a P-256 key and its certificate in slot.
func newCard(slot piv.Slot) *pivtest.Card {
	c := pivtest.NewCard()
	c.GenerateKey(slot, piv.ECCP256)
	return c
}

func insert(svc *pcsctest.Service, reader pcsc.Reader, c *pivtest.Card) {
	svc.AddReader(reader, &pcsctest.Card{ATR: "\x3B\xFD", Respond: c.Respond})
}

// fakeUI answers for the person: the PIN, and whether to try again.
type fakeUI struct {
	pin      string
	confirm  func() bool
	prompts  []string
	confirms []string
}

func (u *fakeUI) RequestValue(prompt string, _ bool) (string, error) {
	u.prompts = append(u.prompts, prompt)
	return u.pin, nil
}

func (u *fakeUI) Confirm(prompt, _, _ string) (bool, error) {
	u.confirms = append(u.confirms, prompt)
	return u.confirm(), nil
}

// identityOf is the identity the identity command writes, and the
// recipient its comment names.
func identityOf(t *testing.T, args ...string) (*identity.Identity, string) {
	t.Helper()
	out, code := agePluginPIV(t, append([]string{"identity"}, args...)...)
	if code != 0 {
		t.Fatalf("identity exits %d: %s", code, out)
	}
	var recipient, line string
	for l := range strings.Lines(out) {
		l = strings.TrimSpace(l)
		if r, ok := strings.CutPrefix(l, "# recipient: "); ok {
			recipient = r
		}
		if strings.HasPrefix(l, "AGE-PLUGIN-PIV-1") {
			line = l
		}
	}
	_, data, err := plugin.ParseIdentity(line)
	if err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	var id identity.Identity
	if err := id.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}
	return &id, recipient
}

func encrypt(t *testing.T, recipient string) *bytes.Buffer {
	t.Helper()
	r, err := tag.ParseRecipient(recipient) //nolint:staticcheck // a card's key is P-256, never post-quantum
	if err != nil {
		t.Fatal(err)
	}
	return encryptTo(t, r)
}

// encryptTo is "a secret", encrypted to r.
func encryptTo(t *testing.T, r age.Recipient) *bytes.Buffer {
	t.Helper()
	var file bytes.Buffer
	w, err := age.Encrypt(&file, r)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("a secret"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return &file
}

func decrypt(t *testing.T, file io.Reader, id age.Identity) (string, error) {
	t.Helper()
	r, err := age.Decrypt(file, id)
	if err != nil {
		return "", err
	}
	b, err := io.ReadAll(r)
	return string(b), err
}

// A file age encrypts to the recipient the command writes, with no plugin,
// decrypts on the card with the identity it writes.
func TestDecrypt(t *testing.T) {
	svc := pcsctest.Use(t)
	insert(svc, "Reader 0", newCard(piv.SlotKeyManagement))

	out, code := agePluginPIV(t, "recipient")
	if code != 0 {
		t.Fatalf("recipient exits %d: %s", code, out)
	}
	id, recipient := identityOf(t)
	if strings.TrimSpace(out) != recipient {
		t.Errorf("recipient writes %q, identity names %q", out, recipient)
	}
	u := &fakeUI{pin: "123456"}
	unwrapper := id.Unwrapper(onCard(t.Context(), u, id))
	got, err := decrypt(t, encrypt(t, recipient), unwrapper)
	if err != nil || got != "a secret" {
		t.Fatalf("decrypted %q: %v", got, err)
	}
	if len(u.prompts) != 1 || !strings.Contains(u.prompts[0], "Reader 0") {
		t.Errorf("asked %q", u.prompts)
	}
}

// Where no card holds the key, the person is asked to insert it: and once
// they have, it decrypts; where they skip it, age tries its other identities.
func TestInsertCard(t *testing.T) {
	svc := pcsctest.Use(t)
	c := newCard(piv.SlotKeyManagement)
	insert(svc, "Reader 0", c)
	id, recipient := identityOf(t)
	svc.RemoveReader("Reader 0")

	skip := &fakeUI{confirm: func() bool { return false }}
	unwrapper := id.Unwrapper(onCard(t.Context(), skip, id))
	if _, err := decrypt(t, encrypt(t, recipient), unwrapper); !isNoMatch(err) {
		t.Errorf("skipped: %v", err)
	}
	if len(skip.confirms) != 1 || !strings.Contains(skip.confirms[0], recipient) {
		t.Errorf("asked %q", skip.confirms)
	}

	inserted := &fakeUI{pin: "123456", confirm: func() bool {
		insert(svc, "Reader 1", c)
		return true
	}}
	unwrapper = id.Unwrapper(onCard(t.Context(), inserted, id))
	if got, err := decrypt(t, encrypt(t, recipient), unwrapper); err != nil || got != "a secret" {
		t.Errorf("inserted: %q, %v", got, err)
	}
}

func TestPINRefused(t *testing.T) {
	svc := pcsctest.Use(t)
	insert(svc, "Reader 0", newCard(piv.SlotKeyManagement))
	id, recipient := identityOf(t)
	unwrapper := id.Unwrapper(onCard(t.Context(), &fakeUI{pin: "000000"}, id))
	if _, err := decrypt(t, encrypt(t, recipient), unwrapper); err == nil || !strings.Contains(err.Error(), "2 tries are left") {
		t.Errorf("a wrong PIN: %v", err)
	}
}

func TestList(t *testing.T) {
	svc := pcsctest.Use(t)
	retired, _ := piv.RetiredSlot(4)
	insert(svc, "Reader 0", newCard(piv.SlotKeyManagement))
	insert(svc, "Reader 1", newCard(retired))
	out, code := agePluginPIV(t, "list")
	if code != 0 || strings.Count(out, "age1tag1") != 2 || !strings.Contains(out, "9D ") || !strings.Contains(out, "85 ") ||
		!strings.Contains(out, "CN=pivtest") {
		t.Errorf("list exits %d:\n%s", code, out)
	}
	if _, code := agePluginPIV(t, "identity", "--slot", "retired-4"); code != 0 {
		t.Error("identity --slot retired-4")
	}
}

func TestPick(t *testing.T) {
	svc := pcsctest.Use(t)
	for name, args := range map[string][]string{
		"no card":          {"recipient"},
		"not key mgmt":     {"recipient", "--slot", "9a"},
		"not a slot":       {"recipient", "--slot", "9b"},
		"two cards":        {"recipient"},
		"no key in a slot": {"identity", "--slot", "82"},
	} {
		if name == "two cards" {
			insert(svc, "Reader 0", newCard(piv.SlotKeyManagement))
			insert(svc, "Reader 1", newCard(piv.SlotKeyManagement))
		}
		out, code := agePluginPIV(t, args...)
		if code == 0 {
			t.Errorf("%s: exits 0: %s", name, out)
		}
		if name == "two cards" && !strings.Contains(out, "--reader") {
			t.Errorf("two cards: %s", out)
		}
		if name == "two cards" {
			svc.RemoveReader("Reader 0")
			svc.RemoveReader("Reader 1")
		}
	}
	if out, code := agePluginPIV(t, "list"); code == 0 {
		t.Errorf("list with no cards: %s", out)
	}
}

func isNoMatch(err error) bool {
	_, ok := errors.AsType[*age.NoIdentityMatchError](err)
	return ok
}
