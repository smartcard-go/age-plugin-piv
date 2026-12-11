package cli

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"filippo.io/age/plugin"
	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/age-plugin-piv/internal/identity"
)

// The test binary is the plugin too, when age runs it as one: see onPath.
func TestMain(m *testing.M) {
	if os.Getenv("AGE_PLUGIN_PIV_TEST") == "plugin" {
		os.Exit(Execute(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func onPath(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "age-plugin-piv"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("AGE_PLUGIN_PIV_TEST", "plugin")
}

func softIdentity(t *testing.T) (*identity.Identity, *ecdh.PrivateKey) {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.New(piv.SlotKeyManagement, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return id, key
}

func TestProtocol(t *testing.T) {
	onPath(t)
	ui := &plugin.ClientUI{
		DisplayMessage: func(_, message string) error { t.Logf("plugin: %s", message); return nil },
		RequestValue: func(_, prompt string, _ bool) (string, error) {
			t.Errorf("plugin asked %q", prompt)
			return "", io.EOF
		},
		Confirm: func(_, prompt, _, _ string) (bool, error) {
			t.Errorf("plugin asked %q", prompt)
			return false, nil
		},
	}
	id, key := softIdentity(t)
	client, err := plugin.NewIdentity(id.String(), ui)
	if err != nil {
		t.Fatal(err)
	}
	file := encryptTo(t, client.Recipient())

	soft := id.Unwrapper(key.ECDH)
	if got, err := decrypt(t, file, soft); err != nil || got != "a secret" {
		t.Fatalf("encrypted through the plugin: %q, %v", got, err)
	}

	other, _ := softIdentity(t)
	if _, err := decrypt(t, encryptTo(t, other.Recipient()), client); !isNoMatch(err) {
		t.Errorf("another key's file, through the plugin: %v", err)
	}
}
