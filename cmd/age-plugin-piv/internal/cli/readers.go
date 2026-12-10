package cli

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

type readerJSON struct {
	Index  int    `json:"index"`
	Reader string `json:"reader"`
}

func (a *App) readersCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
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
				if asJSON {
					return writeJSON(a.Out, []readerJSON{})
				}
				_, err := fmt.Fprintln(a.Out, "no readers attached")
				return err
			}
			rows := make([]readerJSON, len(rs))
			for i, r := range rs {
				rows[i] = readerJSON{
					Index:  i,
					Reader: sanitizeLine(string(r)),
				}
			}
			if asJSON {
				return writeJSON(a.Out, rows)
			}
			s := sheet.New(a.Out)
			s.Header("index", "reader")
			for _, row := range rows {
				s.Row(strconv.Itoa(row.Index), row.Reader)
			}
			return s.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the readers as JSON")
	return cmd
}
