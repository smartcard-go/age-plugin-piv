package cli

import (
	"os"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

type resolvedConfigJSON struct {
	ConfigFile string `json:"config_file,omitempty"`
	Reader     string `json:"reader,omitempty"`
	Slot       string `json:"slot"`
}

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.configFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("AGE_PLUGIN_PIV_CONFIG")
	}
	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "age-plugin-piv",
		EnvPrefix:     "AGE_PLUGIN_PIV",
		ConfigFile:    cfgFile,
		Defaults:      map[string]any{"slot": "9d"},
		ForbiddenKeys: clikitcfg.DefaultForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	a.configUsed = usedFile
	a.reader = v.GetString("reader")
	if a.reader == "" && !cmd.Flags().Changed("reader") {
		a.reader = os.Getenv("PIV_READER")
	}
	a.slot = v.GetString("slot")
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	var asJSON bool
	show := &cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			out := resolvedConfigJSON{
				ConfigFile: a.configUsed,
				Reader:     a.reader,
				Slot:       a.slot,
			}
			if asJSON {
				return writeJSON(a.Out, &out)
			}
			s := sheet.New(a.Out)
			cfgFile := out.ConfigFile
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			s.Row("Config file", cfgFile)
			if out.Reader != "" {
				s.Row("Reader", out.Reader)
			}
			s.Row("Slot", out.Slot)
			return s.Flush()
		},
	}
	show.Flags().BoolVar(&asJSON, "json", false, "write resolved configuration as JSON")
	cmd.AddCommand(show)
	return cmd
}
