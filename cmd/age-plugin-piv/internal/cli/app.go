// Package cli implements the age-plugin-piv command-line interface on Cobra.
package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/age-plugin-piv/internal/card"
)

// ExitStatusError carries the exit code from the age plugin state machine,
// which has already reported any error through the plugin protocol.
type ExitStatusError int

func (c ExitStatusError) Error() string { return fmt.Sprintf("exit status %d", int(c)) }

// App holds I/O streams and parsed flags for one CLI invocation.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	pluginMode string
	configFile string
	configUsed string
	reader     string
	slot       string
}

// Execute runs the age-plugin-piv CLI and returns the process exit code.
func Execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := &App{In: stdin, Out: stdout, Err: stderr}
	root := app.NewRootCmd()

	err := cobrax.Execute(ctx, root, args, app.Err)
	if err == nil {
		return clierr.ExitOK
	}
	if code, ok := errors.AsType[ExitStatusError](err); ok {
		return int(code)
	}
	code := clierr.ExitCode(err, agePluginClassifier)
	if code != clierr.ExitInterrupted {
		if msg := clierr.Reason(err); msg != "" {
			_, _ = fmt.Fprintln(app.Err, "age-plugin-piv:", msg)
		}
	}
	return code
}

func agePluginClassifier(err error) (int, bool) {
	switch {
	case errors.Is(err, pcsc.ErrNoReadersAvailable),
		errors.Is(err, pcsc.ErrNoSmartcard),
		errors.Is(err, card.ErrNotFound):
		return clierr.ExitNoCard, true
	case errors.Is(err, piv.ErrVerificationFailed),
		errors.Is(err, piv.ErrBlocked):
		return clierr.ExitAuth, true
	}
	return 0, false
}

// NewRootCmd constructs the root Cobra command and its subcommands.
func (a *App) NewRootCmd() *cobra.Command {
	a.Out = cmp.Or(a.Out, io.Discard)
	a.Err = cmp.Or(a.Err, io.Discard)

	root := &cobra.Command{
		Use:           "age-plugin-piv",
		Short:         "encrypt files to the keys on PIV cards, and decrypt them on the card",
		Version:       version(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			switch cmd.Name() {
			case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
				return nil
			}
			if p := cmd.Parent(); p != nil && p.Name() == "completion" {
				return nil
			}
			return a.loadConfig(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("age-plugin") {
				return cmd.Help()
			}
			return a.runPlugin(cmd.Context())
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("age-plugin-piv version {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&a.configFile, "config", "", "path to YAML, TOML, or JSON config file (default: ~/.config/age-plugin-piv/config.*; env AGE_PLUGIN_PIV_CONFIG)")
	pf.StringVarP(&a.reader, "reader", "r", "", "reader name, substring, or 0-based index from age-plugin-piv readers (env AGE_PLUGIN_PIV_READER, PIV_READER)")
	_ = root.MarkPersistentFlagFilename("config", "yaml", "yml", "toml", "json")
	_ = root.RegisterFlagCompletionFunc("reader", cobrax.CompleteReaders(readerNames))

	// age runs the plugin with --age-plugin=identity-v1 or recipient-v1 and
	// speaks the plugin protocol on stdin and stdout. Never read from config or env.
	root.Flags().StringVar(&a.pluginMode, "age-plugin", "", "age plugin state machine")
	_ = root.Flags().MarkHidden("age-plugin")

	root.AddCommand(
		a.listCmd(),
		a.recipientCmd(),
		a.identityCmd(),
		a.readersCmd(),
		a.configCmd(),
	)

	cobrax.AttachExamples(root, examples)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// version is the module's version, as go install or the release built it.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}
