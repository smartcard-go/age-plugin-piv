// Command age-plugin-piv is an age plugin for the keys on PIV cards: a file
// is encrypted to a card's key management key, and decrypted on the card.
//
// The recipient is age's own age1tag1…, so age 1.3 and later encrypts to it
// without the plugin; decrypting needs it:
//
//	age-plugin-piv list                          # the keys age can use, on the cards in the readers
//	age-plugin-piv identity > identity.txt       # AGE-PLUGIN-PIV-1…, for 9D by default
//	age -r age1tag1… -o secret.age secret.txt    # no plugin, no card
//	age -d -i identity.txt secret.age            # on the card
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/urfave/cli/v3"
)

func main() { os.Exit(run(os.Args, os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := newApp(stdin, stdout, stderr).Run(ctx, args)
	if code, ok := errors.AsType[exitStatusError](err); ok {
		return int(code)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "age-plugin-piv:", err)
		return 1
	}
	return 0
}

// exitStatusError is how the plugin protocol ended, which it has already
// reported.
type exitStatusError int

func (c exitStatusError) Error() string { return fmt.Sprintf("exit status %d", int(c)) }

func newApp(stdin io.Reader, stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name:                  "age-plugin-piv",
		Usage:                 "encrypt files to the keys on PIV cards, and decrypt them on the card",
		Version:               version(),
		Reader:                stdin,
		Writer:                stdout,
		ErrWriter:             stderr,
		EnableShellCompletion: true,
		Flags: []cli.Flag{
			// age runs the plugin with this, and speaks the plugin protocol on
			// its standard input and output.
			&cli.StringFlag{Name: "age-plugin", Hidden: true},
		},
		Commands: []*cli.Command{listCommand(), recipientCommand(), identityCommand()},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if !cmd.IsSet("age-plugin") {
				return cli.ShowRootCommandHelp(cmd)
			}
			return runPlugin(ctx, cmd.String("age-plugin"), stdin, stdout, stderr)
		},
	}
}

// version is the module's version, as go install or the release built it.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}
