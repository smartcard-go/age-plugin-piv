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
	"os"
	"os/signal"

	"github.com/smartcard-go/age-plugin-piv/cmd/age-plugin-piv/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return cli.Execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}
