package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/age-plugin-piv/internal/card"
	"github.com/smartcard-go/age-plugin-piv/internal/identity"
)

type keyJSON struct {
	Slot      string `json:"slot"`
	Recipient string `json:"recipient"`
	Subject   string `json:"subject"`
	Reader    string `json:"reader"`
}

func (a *App) listCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "list the keys age can use on the cards in the readers, and their recipients",
		Long: "A key age can use is a P-256 key that establishes keys, in slot 9D or a retired key " +
			"management slot, 82 to 95, with its certificate: the key's public key is read from it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			keys, err := card.Keys(cmd.Context(), a.reader)
			if err != nil {
				return err
			}
			if len(keys) == 0 {
				return clierr.Explain(
					"no card in a reader has a key age can use: a P-256 key in 9D or 82 to 95, with its certificate",
					clierr.ErrNoCard,
				)
			}
			rows := make([]keyJSON, 0, len(keys))
			for _, k := range keys {
				id, err := identity.New(k.Slot, k.Public)
				if err != nil {
					return err
				}
				rows = append(rows, keyJSON{
					Slot:      fmt.Sprintf("%02X", byte(k.Slot)),
					Recipient: id.Recipient().String(),
					Subject:   sanitizeLine(k.Certificate.Subject.String()),
					Reader:    sanitizeLine(string(k.Reader)),
				})
			}
			if asJSON {
				return writeJSON(a.Out, rows)
			}
			s := sheet.New(a.Out)
			s.Header("slot", "recipient", "subject", "reader")
			for _, r := range rows {
				s.Row(r.Slot, r.Recipient, r.Subject, r.Reader)
			}
			return s.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the keys as JSON")
	return cmd
}

func (a *App) recipientCmd() *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "recipient",
		Short: "write the age1tag1… recipient of a card's key, which age encrypts to without the plugin",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, id, err := a.pick(cmd.Context())
			if err != nil {
				return err
			}
			return termio.Output(a.Out, outPath, []byte(id.Recipient().String()+"\n"))
		},
	}
	a.addSlotFlag(cmd)
	addOutFlag(cmd, &outPath, "write the recipient to FILE instead of stdout", "txt", "pub")
	return cmd
}

func (a *App) identityCmd() *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "identity",
		Short: "write the AGE-PLUGIN-PIV-1… identity of a card's key, for age -d -i",
		Long: "The identity names the key, by its slot and public key, not the card: any card that " +
			"holds the key decrypts with it. It is no secret: the key never leaves the card.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, id, err := a.pick(cmd.Context())
			if err != nil {
				return err
			}
			body := fmt.Sprintf("# created: %s\n# slot: %v\n# subject: %s\n# recipient: %s\n%s\n",
				time.Now().Format(time.RFC3339), k.Slot, sanitizeLine(k.Certificate.Subject.String()), id.Recipient(), id)
			return termio.Output(a.Out, outPath, []byte(body))
		},
	}
	a.addSlotFlag(cmd)
	addOutFlag(cmd, &outPath, "write the identity to FILE instead of stdout", "txt", "key")
	return cmd
}

func (a *App) addSlotFlag(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&a.slot, "slot", "s", "9d", "the slot: 9d, or a retired key management slot, 82 to 95 or retired-1 to retired-20 (env AGE_PLUGIN_PIV_SLOT)")
	_ = cmd.RegisterFlagCompletionFunc("slot", completeKeyEstSlots)
}

func addOutFlag(cmd *cobra.Command, outPath *string, usage string, exts ...string) {
	cmd.Flags().StringVarP(outPath, "out", "o", "", usage)
	_ = cmd.MarkFlagFilename("out", exts...)
}

func sanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, s)
}

// pick is the one key in the slot the command names, on the cards in the
// readers it names.
func (a *App) pick(ctx context.Context) (card.Key, *identity.Identity, error) {
	var slot piv.Slot
	if err := slot.UnmarshalText([]byte(a.slot)); err != nil {
		return card.Key{}, nil, clierr.Usage("--slot: %v", err)
	}
	if !slot.KeyEstablishment() {
		return card.Key{}, nil, clierr.Usage("--slot: %v establishes no keys: 9D or a retired key management slot, 82 to 95", slot)
	}
	keys, err := card.Keys(ctx, a.reader)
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
		return card.Key{}, nil, clierr.Explain(
			fmt.Sprintf("no card in a reader has a P-256 key in %v, with its certificate", slot),
			clierr.ErrNoCard,
		)
	case 1:
		id, err := identity.New(in[0].Slot, in[0].Public)
		return in[0], id, err
	}
	readers := make([]string, len(in))
	for i, k := range in {
		readers[i] = string(k.Reader)
	}
	return card.Key{}, nil, clierr.Usage("%d cards have a key in %v: name one with --reader: %s", len(in), slot, strings.Join(readers, "; "))
}
