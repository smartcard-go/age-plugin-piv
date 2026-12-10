// Package cli implements the age-plugin-piv command-line interface on Cobra.
package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime/debug"

	"github.com/spf13/cobra"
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
	reader     string
	slot       string
}

// Execute runs the age-plugin-piv CLI and returns the process exit code.
func Execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := &App{In: stdin, Out: stdout, Err: stderr}
	cmd := app.NewRootCmd()
	cmd.SetArgs(args)

	err := cmd.ExecuteContext(ctx)
	if code, ok := errors.AsType[ExitStatusError](err); ok {
		return int(code)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "age-plugin-piv:", err)
		return 1
	}
	return 0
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
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("age-plugin") {
				return cmd.Help()
			}
			return runPlugin(cmd.Context(), a.pluginMode, a.In, a.Out, a.Err)
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("age-plugin-piv version {{.Version}}\n")

	// age runs the plugin with --age-plugin=identity-v1 or recipient-v1 and
	// speaks the plugin protocol on stdin and stdout.
	root.Flags().StringVar(&a.pluginMode, "age-plugin", "", "age plugin state machine")
	_ = root.Flags().MarkHidden("age-plugin")

	root.AddCommand(a.listCmd(), a.recipientCmd(), a.identityCmd())
	return root
}

// version is the module's version, as go install or the release built it.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}
