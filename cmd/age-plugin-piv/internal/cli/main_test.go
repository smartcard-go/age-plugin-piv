package cli

import (
	"bytes"
	"strings"
	"testing"
)

// agePluginPIV runs the command, and is what it wrote and its exit code.
func agePluginPIV(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out bytes.Buffer
	code := Execute(t.Context(), args, strings.NewReader(""), &out, &out)
	return out.String(), code
}

func TestVersion(t *testing.T) {
	t.Parallel()
	out, code := agePluginPIV(t, "--version")
	if code != 0 || !strings.HasPrefix(out, "age-plugin-piv version ") {
		t.Errorf("--version exits %d: %q", code, out)
	}
}

func TestHelp(t *testing.T) {
	t.Parallel()
	out, code := agePluginPIV(t)
	if code != 0 || !strings.Contains(out, "decrypt them on the card") {
		t.Errorf("exits %d: %q", code, out)
	}
}

func TestUnknownStateMachine(t *testing.T) {
	t.Parallel()
	out, code := agePluginPIV(t, "--age-plugin=identity-v9")
	if code == 0 || !strings.Contains(out, "identity-v9") {
		t.Errorf("exits %d: %q", code, out)
	}
}
