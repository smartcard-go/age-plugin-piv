package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/smartcard-go/piv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/age-plugin-piv/internal/card"
	"github.com/smartcard-go/age-plugin-piv/internal/identity"
)

func listCommand() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "list the keys age can use on the cards in the readers, and their recipients",
		Description: "A key age can use is a P-256 key that establishes keys, in slot 9D or a retired key " +
			"management slot, 82 to 95, with its certificate: the key's public key is read from it.",
		Flags: []cli.Flag{readerFlag()},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			keys, err := card.Keys(ctx, cmd.String("reader"))
			if err != nil {
				return err
			}
			if len(keys) == 0 {
				return errors.New("no card in a reader has a key age can use: a P-256 key in 9D or 82 to 95, with its certificate")
			}
			w := tabwriter.NewWriter(cmd.Root().Writer, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "SLOT\tRECIPIENT\tSUBJECT\tREADER")
			for _, k := range keys {
				id, err := identity.New(k.Slot, k.Public)
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintf(w, "%02X\t%s\t%s\t%s\n", byte(k.Slot), id.Recipient(), sanitizeLine(k.Certificate.Subject.String()), sanitizeLine(string(k.Reader)))
			}
			return w.Flush()
		},
	}
}

func recipientCommand() *cli.Command {
	return &cli.Command{
		Name:  "recipient",
		Usage: "write the age1tag1… recipient of a card's key, which age encrypts to without the plugin",
		Flags: []cli.Flag{slotFlag(), readerFlag()},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			_, id, err := pick(ctx, cmd)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.Root().Writer, id.Recipient())
			return err
		},
	}
}

func identityCommand() *cli.Command {
	return &cli.Command{
		Name:  "identity",
		Usage: "write the AGE-PLUGIN-PIV-1… identity of a card's key, for age -d -i",
		Description: "The identity names the key, by its slot and public key, not the card: any card that " +
			"holds the key decrypts with it. It is no secret: the key never leaves the card.",
		Flags: []cli.Flag{slotFlag(), readerFlag()},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			k, id, err := pick(ctx, cmd)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.Root().Writer, "# created: %s\n# slot: %v\n# subject: %s\n# recipient: %s\n%s\n",
				time.Now().Format(time.RFC3339), k.Slot, sanitizeLine(k.Certificate.Subject.String()), id.Recipient(), id)
			return err
		},
	}
}

func sanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func slotFlag() cli.Flag {
	return &cli.StringFlag{
		Name:  "slot",
		Value: "9d",
		Usage: "the `SLOT`: 9d, or a retired key management slot, 82 to 95 or retired-1 to retired-20",
	}
}

func readerFlag() cli.Flag {
	return &cli.StringFlag{Name: "reader", Usage: "only the readers whose `NAME` holds this"}
}

// pick is the one key in the slot the command names, on the cards in the
// readers it names.
func pick(ctx context.Context, cmd *cli.Command) (card.Key, *identity.Identity, error) {
	var slot piv.Slot
	if err := slot.UnmarshalText([]byte(cmd.String("slot"))); err != nil {
		return card.Key{}, nil, fmt.Errorf("--slot: %w", err)
	}
	if !slot.KeyEstablishment() {
		return card.Key{}, nil, fmt.Errorf("--slot: %v establishes no keys: 9D or a retired key management slot, 82 to 95", slot)
	}
	keys, err := card.Keys(ctx, cmd.String("reader"))
	if err != nil {
		return card.Key{}, nil, err
	}
	var in []card.Key
	for _, k := range keys {
		if k.Slot == slot {
			in = append(in, k)
		}
	}
	switch len(in) {
	case 0:
		return card.Key{}, nil, fmt.Errorf("no card in a reader has a P-256 key in %v, with its certificate", slot)
	case 1:
		id, err := identity.New(in[0].Slot, in[0].Public)
		return in[0], id, err
	}
	readers := make([]string, len(in))
	for i, k := range in {
		readers[i] = string(k.Reader)
	}
	return card.Key{}, nil, fmt.Errorf("%d cards have a key in %v: name one with --reader: %s", len(in), slot, strings.Join(readers, "; "))
}
