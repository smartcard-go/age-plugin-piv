package cli

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/age-plugin-piv/internal/card"
	"github.com/smartcard-go/age-plugin-piv/internal/identity"
)

// runPlugin speaks the age plugin protocol, the state machine age names, on
// stdin and stdout: nothing else may be written to stdout.
func runPlugin(ctx context.Context, stateMachine string, stdin io.Reader, stdout, stderr io.Writer) error {
	p, err := plugin.New(identity.Name)
	if err != nil {
		return err
	}
	p.SetIO(stdin, stdout, stderr)
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		var id identity.Identity
		if err := id.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		return id.Unwrapper(onCard(ctx, p, &id)), nil
	})
	// age -e -i identity.txt encrypts to the identity's own key.
	p.HandleIdentityAsRecipient(func(data []byte) (age.Recipient, error) {
		var id identity.Identity
		if err := id.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		return id.Recipient(), nil
	})
	var code int
	switch stateMachine {
	case "identity-v1":
		code = p.IdentityV1()
	case "recipient-v1":
		code = p.RecipientV1()
	default:
		return fmt.Errorf("age speaks a plugin protocol this plugin does not: %q", stateMachine)
	}
	if code != 0 {
		return ExitStatusError(code)
	}
	return nil
}

// ui is what the plugin asks of a person through age: *plugin.Plugin.
type ui interface {
	RequestValue(prompt string, secret bool) (string, error)
	Confirm(prompt, yes, no string) (bool, error)
}

// onCard is the key agreement of id's key, on whichever card holds it. Where
// none does, the person is asked to insert it, or to skip it, for age to try
// its other identities.
func onCard(ctx context.Context, u ui, id *identity.Identity) identity.Agree {
	pin := func(r pcsc.Reader, ref piv.Reference) ([]byte, error) {
		pin, err := u.RequestValue(fmt.Sprintf("The %v of the card in %s:", ref, sanitizeLine(string(r))), true)
		return []byte(pin), err
	}
	return func(peer *ecdh.PublicKey) ([]byte, error) {
		for {
			z, err := card.Agree(ctx, id.Slot(), id.Public(), peer, pin)
			if !errors.Is(err, card.ErrNotFound) {
				return z, refusal(err)
			}
			again, err := u.Confirm(fmt.Sprintf("Insert the PIV card whose %v key is %s.", id.Slot(), id.Recipient()), "Try again", "Skip")
			if err != nil {
				return nil, err
			}
			if !again {
				return nil, age.ErrIncorrectIdentity
			}
		}
	}
}

// refusal says what a refused PIN means: how many tries are left, or that it
// is blocked.
func refusal(err error) error {
	status, ok := piv.VerificationStatusOf(err)
	switch {
	case !ok:
		return err
	case status.Blocked:
		return errors.New("the PIN is blocked: the card's PUK unblocks it")
	case status.Retries == 1:
		return errors.New("the PIN was refused: 1 try is left before it is blocked")
	}
	return fmt.Errorf("the PIN was refused: %d tries are left", status.Retries)
}
