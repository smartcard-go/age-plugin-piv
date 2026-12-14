package cli

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/age-plugin-piv/internal/card"
	"github.com/smartcard-go/age-plugin-piv/internal/identity"
)

// runPlugin speaks the age plugin protocol, the state machine age names, on
// stdin and stdout: nothing else may be written to stdout.
func (a *App) runPlugin(ctx context.Context) error {
	p, err := plugin.New(identity.Name)
	if err != nil {
		return err
	}
	p.SetIO(a.In, a.Out, a.Err)
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		var id identity.Identity
		if err := id.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		return id.Unwrapper(onCardIn(ctx, p, &id, a.reader)), nil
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
	switch a.pluginMode {
	case "identity-v1":
		code = p.IdentityV1()
	case "recipient-v1":
		code = p.RecipientV1()
	default:
		return clierr.Usage("age speaks a plugin protocol this plugin does not: %q", a.pluginMode)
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
	return onCardIn(ctx, u, id, "")
}

// onCardIn behaves like onCard, optionally restricting key agreement to
// readers matching reader when reader is non-empty.
func onCardIn(ctx context.Context, u ui, id *identity.Identity, reader string) identity.Agree {
	pin := func(r pcsc.Reader, ref piv.Reference) ([]byte, error) {
		pin, err := u.RequestValue(fmt.Sprintf("The %v of the card in %s:", ref, sanitizeLine(string(r))), true)
		return []byte(pin), err
	}
	return func(peer *ecdh.PublicKey) ([]byte, error) {
		for {
			z, err := card.AgreeIn(ctx, reader, id.Slot(), id.Public(), peer, pin)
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
