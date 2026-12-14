package cli

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

func (a *App) readersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "list attached smartcard readers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rs, err := pcsc.ReadersContext(cmd.Context())
			if errors.Is(err, pcsc.ErrNoReadersAvailable) {
				rs = nil
				err = nil
			}
			if err != nil {
				return err
			}
			if len(rs) == 0 {
				_, err := fmt.Fprintln(a.Out, "no readers attached")
				return err
			}
			s := sheet.New(a.Out)
			s.Header("index", "reader")
			for i, r := range rs {
				s.Row(strconv.Itoa(i), sanitizeLine(string(r)))
			}
			return s.Flush()
		},
	}
}
