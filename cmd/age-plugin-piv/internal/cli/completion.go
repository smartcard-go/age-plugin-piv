package cli

import (
	"errors"
	"strings"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"
)

var examples = map[string]string{
	"":            "age-plugin-piv list\nage-plugin-piv recipient -o recipient.txt\nage-plugin-piv identity -o identity.txt",
	"list":        "age-plugin-piv list\nage-plugin-piv list --reader 0\nage-plugin-piv list --json",
	"recipient":   "age-plugin-piv recipient\nage-plugin-piv recipient --slot 9d --out recipient.txt\nage-plugin-piv recipient --reader yubikey --slot retired-1",
	"identity":    "age-plugin-piv identity\nage-plugin-piv identity --slot 9d --out identity.txt\nage-plugin-piv identity --reader 0 --slot 82",
	"readers":     "age-plugin-piv readers\nage-plugin-piv readers --json",
	"config show": "age-plugin-piv config show\nage-plugin-piv config show --json",
}

func readerNames() ([]string, error) {
	rs, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, len(rs))
	for i, r := range rs {
		names[i] = string(r)
	}
	return names, nil
}

func completeKeyEstSlots(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	var out []string
	for s := range piv.KeyEstablishmentSlots() {
		ref, _ := s.MarshalText()
		out = append(out, strings.ToLower(string(ref))+"\t"+s.Name())
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}
