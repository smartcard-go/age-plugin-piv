package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"age-plugin-piv", "--version"}, &out, &out); code != 0 {
		t.Fatalf("--version exits %d: %s", code, out.String())
	}
	if !strings.HasPrefix(out.String(), "age-plugin-piv version ") {
		t.Errorf("--version writes %q", out.String())
	}
}

func TestHelp(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"age-plugin-piv"}, &out, &out); code != 0 {
		t.Fatalf("exits %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "decrypt them on the card") {
		t.Errorf("help says %q", out.String())
	}
}
