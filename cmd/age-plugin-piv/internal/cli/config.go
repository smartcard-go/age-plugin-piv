package cli

import (
	"os"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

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
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			s := sheet.New(a.Out)
			cfgFile := a.configUsed
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			s.Row("Config file", cfgFile)
			if a.reader != "" {
				s.Row("Reader", a.reader)
			}
			s.Row("Slot", a.slot)
			return s.Flush()
		},
	})
	return cmd
}
