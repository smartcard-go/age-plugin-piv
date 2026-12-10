package cli

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/age-plugin-piv/internal/card"
)

func isolateEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("AGE_PLUGIN_PIV_CONFIG", "")
	t.Setenv("AGE_PLUGIN_PIV_READER", "")
	t.Setenv("AGE_PLUGIN_PIV_SLOT", "")
	t.Setenv("AGE_PLUGIN_PIV_AGE_PLUGIN", "")
	t.Setenv("PIV_READER", "")
}

func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code = Execute(t.Context(), args, strings.NewReader(""), &outBuf, &errBuf)
	return outBuf.String(), errBuf.String(), code
}

func insertCounted(svc *pcsctest.Service, reader pcsc.Reader, c *pivtest.Card, count *atomic.Int64) {
	svc.AddReader(reader, &pcsctest.Card{
		ATR: "\x3B\xFD",
		Respond: func(apdu []byte) ([]byte, error) {
			count.Add(1)
			return c.Respond(apdu)
		},
	})
}

func TestMultiReaderCLI(t *testing.T) {
	isolateEnv(t)
	svc := pcsctest.Use(t)

	// Non-empty --reader with zero attached readers exits ExitNoCard (3).
	_, errOut, code := runCLI(t, "list", "-r", "yubikey")
	if code != clierr.ExitNoCard || !strings.Contains(errOut, "no smartcard readers attached") {
		t.Fatalf("list -r yubikey (no readers) = code %d, stderr %q", code, errOut)
	}

	c0 := newCard(piv.SlotKeyManagement)
	c1 := newCard(piv.SlotKeyManagement)
	insert(svc, "Yubico YubiKey 00 00", c0)
	insert(svc, "ACS ACR122U 01 00", c1)

	// list --json lists both keys cleanly.
	stdout, stderr, code := runCLI(t, "list", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("list --json: code=%d stderr=%q", code, stderr)
	}
	var rows []keyJSON
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("unmarshal list --json: %v\n%s", err, stdout)
	}
	if len(rows) != 2 || rows[0].Reader != "Yubico YubiKey 00 00" || rows[1].Reader != "ACS ACR122U 01 00" {
		t.Fatalf("list --json rows = %+v", rows)
	}

	// Case-insensitive substring, 0-based index, and exact name.
	for name, args := range map[string][]string{
		"substring": {"recipient", "-r", "yubikey"},
		"index 0":   {"recipient", "--reader", "0"},
		"exact":     {"recipient", "--reader", "Yubico YubiKey 00 00"},
	} {
		out, errOut, code := runCLI(t, args...)
		if code != 0 || errOut != "" || strings.TrimSpace(out) != rows[0].Recipient {
			t.Errorf("%s: code=%d out=%q err=%q want=%q", name, code, out, errOut, rows[0].Recipient)
		}
	}

	// Index 1 and substring "acs" pick card 1.
	for _, selector := range []string{"1", "acs"} {
		out, errOut, code := runCLI(t, "identity", "-r", selector)
		if code != 0 || errOut != "" || !strings.Contains(out, rows[1].Recipient) {
			t.Errorf("identity -r %q: code=%d out=%q err=%q", selector, code, out, errOut)
		}
	}

	// Out-of-range index, negative index, and unknown reader return ExitUsage (2).
	for _, sel := range []string{"9", "-1", "unknown-reader"} {
		_, errOut, code := runCLI(t, "list", "-r", sel)
		if code != clierr.ExitUsage {
			t.Errorf("list -r %q: code=%d want=%d stderr=%q", sel, code, clierr.ExitUsage, errOut)
		}
	}
}

func TestScopedAgreeInPlugin(t *testing.T) {
	isolateEnv(t)
	svc := pcsctest.Use(t)

	c0 := newCard(piv.SlotKeyManagement)
	c1 := newCard(piv.SlotKeyManagement)
	var apdus0, apdus1 atomic.Int64
	insertCounted(svc, "Reader 0", c0, &apdus0)
	insertCounted(svc, "Reader 1", c1, &apdus1)

	id1, recipient1 := identityOf(t, "-r", "Reader 1")
	apdus0.Store(0)

	// Decrypting id1 scoped to Reader 1 succeeds and sends zero APDUs to Reader 0.
	u := &fakeUI{pin: "123456"}
	unwrapper := id1.Unwrapper(onCardIn(t.Context(), u, id1, "Reader 1"))
	got, err := decrypt(t, encrypt(t, recipient1), unwrapper)
	if err != nil || got != "a secret" {
		t.Fatalf("scoped decrypt = %q, %v", got, err)
	}
	if apdus0.Load() != 0 {
		t.Fatalf("scoped decrypt sent %d APDUs to non-matching Reader 0, want 0", apdus0.Load())
	}

	// Scoped to Reader 2 (not yet attached): Reader 0 and Reader 1 are untouched,
	// age prompts to insert the card, and once Reader 2 is attached it decrypts.
	svc.RemoveReader("Reader 1")
	apdus0.Store(0)
	inserted := &fakeUI{
		pin: "123456",
		confirm: func() bool {
			insert(svc, "Reader 2", c1)
			return true
		},
	}
	unwrapper = id1.Unwrapper(onCardIn(t.Context(), inserted, id1, "Reader 2"))
	got, err = decrypt(t, encrypt(t, recipient1), unwrapper)
	if err != nil || got != "a secret" {
		t.Fatalf("scoped hotplug decrypt = %q, %v", got, err)
	}
	if len(inserted.confirms) != 1 {
		t.Fatalf("expected 1 insert prompt, got %d", len(inserted.confirms))
	}
	if apdus0.Load() != 0 {
		t.Fatalf("scoped hotplug sent %d APDUs to non-matching Reader 0, want 0", apdus0.Load())
	}

	// End-to-end Execute(--age-plugin=identity-v1) honoring AGE_PLUGIN_PIV_READER
	// without touching non-matching Reader 0 or polluting stdout.
	t.Setenv("AGE_PLUGIN_PIV_READER", "Reader 2")
	apdus0.Store(0)
	ct := encrypt(t, recipient1)
	var stanzaLines []string
	inHeader := true
	for line := range strings.Lines(ct.String()) {
		if strings.HasPrefix(line, "---") {
			break
		}
		if strings.HasPrefix(line, "-> p256tag") {
			stanzaLines = append(stanzaLines, strings.TrimRight(line, "\r\n"))
			inHeader = false
			continue
		}
		if !inHeader {
			stanzaLines = append(stanzaLines, strings.TrimRight(line, "\r\n"))
		}
	}
	if len(stanzaLines) < 2 {
		t.Fatalf("failed to extract stanza from ciphertext:\n%s", ct.String())
	}
	stanzaHeader := strings.TrimPrefix(stanzaLines[0], "-> ")
	stanzaBody := strings.Join(stanzaLines[1:], "\n")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Execute(t.Context(), []string{"--age-plugin=identity-v1"}, inR, outW, &errBuf)
		_ = outW.Close()
	}()

	_, _ = io.WriteString(inW, "-> add-identity "+id1.String()+"\n\n")
	_, _ = io.WriteString(inW, "-> recipient-stanza 0 "+stanzaHeader+"\n"+stanzaBody+"\n")
	_, _ = io.WriteString(inW, "-> done\n\n")

	sc := bufio.NewScanner(outR)
	gotFileKey := false
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "-> request-secret"):
			// In age-plugin v1, a stanza body terminates at the first line shorter than 64 bytes.
			for sc.Scan() {
				if len(sc.Text()) < 64 {
					break
				}
			}
			pinB64 := base64.RawStdEncoding.EncodeToString([]byte("123456"))
			_, _ = io.WriteString(inW, "-> ok\n"+pinB64+"\n")
		case strings.HasPrefix(line, "-> file-key 0"):
			for sc.Scan() {
				if len(sc.Text()) < 64 {
					break
				}
			}
			gotFileKey = true
			_, _ = io.WriteString(inW, "-> ok\n\n")
		case line == "-> done":
			_ = inW.Close()
		case strings.HasPrefix(line, "-> "):
			// Unknown or GREASE stanza: drain body and reply unsupported per age-plugin v1.
			for sc.Scan() {
				if len(sc.Text()) < 64 {
					break
				}
			}
			_, _ = io.WriteString(inW, "-> unsupported\n\n")
		}
	}
	if code := <-done; code != 0 || errBuf.Len() != 0 {
		t.Fatalf("Execute(--age-plugin=identity-v1): code=%d stderr=%q", code, errBuf.String())
	}
	if !gotFileKey {
		t.Fatal("plugin protocol did not return file-key")
	}
	if apdus0.Load() != 0 {
		t.Fatalf("Execute plugin mode sent %d APDUs to non-matching Reader 0, want 0", apdus0.Load())
	}
}

func TestOutputFlag(t *testing.T) {
	isolateEnv(t)
	svc := pcsctest.Use(t)
	insert(svc, "Reader 0", newCard(piv.SlotKeyManagement))

	dir := t.TempDir()
	recPath := filepath.Join(dir, "recipient.txt")
	idPath := filepath.Join(dir, "identity.key")

	out, errOut, code := runCLI(t, "recipient", "-o", recPath)
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("recipient -o: code=%d out=%q err=%q", code, out, errOut)
	}
	recBytes, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(recBytes), "age1tag1") {
		t.Errorf("recipient file = %q", string(recBytes))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(recPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("recipient file perm = %04o, want 0600", perm)
		}
	}

	out, errOut, code = runCLI(t, "identity", "--out", idPath)
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("identity --out: code=%d out=%q err=%q", code, out, errOut)
	}
	idBytes, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(idBytes), "AGE-PLUGIN-PIV-1") || !strings.Contains(string(idBytes), strings.TrimSpace(string(recBytes))) {
		t.Errorf("identity file = %q", string(idBytes))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(idPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("identity file perm = %04o, want 0600", perm)
		}
	}
}

func TestReadersCommand(t *testing.T) {
	isolateEnv(t)
	svc := pcsctest.Use(t)

	// Zero readers attached.
	out, errOut, code := runCLI(t, "readers")
	if code != 0 || errOut != "" || strings.TrimSpace(out) != "no readers attached" {
		t.Fatalf("readers (empty): code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = runCLI(t, "readers", "--json")
	if code != 0 || errOut != "" || strings.TrimSpace(out) != "[]" {
		t.Fatalf("readers --json (empty): code=%d out=%q err=%q", code, out, errOut)
	}

	// Multiple readers attached.
	svc.AddReader("Reader Alpha", nil)
	svc.AddReader("Reader Beta", nil)

	out, errOut, code = runCLI(t, "readers")
	if code != 0 || errOut != "" || !strings.Contains(out, "INDEX") || !strings.Contains(out, "READER") ||
		!strings.Contains(out, "Reader Alpha") || !strings.Contains(out, "Reader Beta") {
		t.Fatalf("readers table: code=%d out=%q err=%q", code, out, errOut)
	}

	out, errOut, code = runCLI(t, "readers", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("readers --json: code=%d err=%q", code, errOut)
	}
	var got []readerJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal readers --json: %v\n%s", err, out)
	}
	if len(got) != 2 || got[0] != (readerJSON{Index: 0, Reader: "Reader Alpha"}) || got[1] != (readerJSON{Index: 1, Reader: "Reader Beta"}) {
		t.Fatalf("readers --json = %+v", got)
	}
}

func TestConfigPrecedenceAndShow(t *testing.T) {
	isolateEnv(t)

	decodeCfg := func(t *testing.T, raw string) resolvedConfigJSON {
		t.Helper()
		var c resolvedConfigJSON
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatalf("unmarshal config show: %v\n%s", err, raw)
		}
		return c
	}

	// 1. Defaults when no config file or env vars exist.
	out, errOut, code := runCLI(t, "config", "show")
	if code != 0 || errOut != "" || !strings.Contains(out, "(none)") || !strings.Contains(out, "9d") {
		t.Fatalf("config show (defaults): code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = runCLI(t, "config", "show", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("config show --json: code=%d err=%q", code, errOut)
	}
	cfg := decodeCfg(t, out)
	if cfg.ConfigFile != "" || cfg.Reader != "" || cfg.Slot != "9d" {
		t.Fatalf("defaults config = %+v", cfg)
	}

	// 2. PIV_READER fallback when reader is otherwise unset.
	t.Setenv("PIV_READER", "Fallback PIV Reader")
	out, _, code = runCLI(t, "config", "show", "--json")
	if code != 0 {
		t.Fatalf("config show (PIV_READER): code=%d", code)
	}
	cfg = decodeCfg(t, out)
	if cfg.Reader != "Fallback PIV Reader" {
		t.Fatalf("PIV_READER fallback got %q, want %q", cfg.Reader, "Fallback PIV Reader")
	}

	// 3. Auto-discovered config file under $XDG_CONFIG_HOME/age-plugin-piv/config.yaml.
	autoDir := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "age-plugin-piv")
	if err := os.MkdirAll(autoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	autoFile := filepath.Join(autoDir, "config.yaml")
	if err := os.WriteFile(autoFile, []byte("reader: Config Reader\nslot: \"85\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code = runCLI(t, "config", "show", "--json")
	if code != 0 {
		t.Fatalf("config show (auto file): code=%d", code)
	}
	cfg = decodeCfg(t, out)
	if cfg.ConfigFile != autoFile || cfg.Reader != "Config Reader" || cfg.Slot != "85" {
		t.Fatalf("auto config = %+v", cfg)
	}

	// 4. Custom --config file overrides auto-discovered config.
	customFile := filepath.Join(t.TempDir(), "custom.yaml")
	if err := os.WriteFile(customFile, []byte("reader: Custom Reader\nslot: \"82\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code = runCLI(t, "--config", customFile, "config", "show", "--json")
	if code != 0 {
		t.Fatalf("config show (--config): code=%d", code)
	}
	cfg = decodeCfg(t, out)
	if cfg.ConfigFile != customFile || cfg.Reader != "Custom Reader" || cfg.Slot != "82" {
		t.Fatalf("custom config = %+v", cfg)
	}

	// 5. AGE_PLUGIN_PIV_* env vars beat config file.
	t.Setenv("AGE_PLUGIN_PIV_READER", "Env Reader")
	t.Setenv("AGE_PLUGIN_PIV_SLOT", "83")
	out, _, code = runCLI(t, "--config", customFile, "config", "show", "--json")
	if code != 0 {
		t.Fatalf("config show (env): code=%d", code)
	}
	cfg = decodeCfg(t, out)
	if cfg.Reader != "Env Reader" || cfg.Slot != "83" {
		t.Fatalf("env override config = %+v", cfg)
	}

	// 6. Explicit CLI flag beats env vars.
	out, _, code = runCLI(t, "--config", customFile, "-r", "Flag Reader", "config", "show", "--json")
	if code != 0 {
		t.Fatalf("config show (flag): code=%d", code)
	}
	cfg = decodeCfg(t, out)
	if cfg.Reader != "Flag Reader" {
		t.Fatalf("flag override reader = %q, want Flag Reader", cfg.Reader)
	}

	// 7. Explicit --reader "" clears env/config/PIV_READER.
	out, _, code = runCLI(t, "--config", customFile, "--reader", "", "config", "show", "--json")
	if code != 0 {
		t.Fatalf("config show (--reader ''): code=%d", code)
	}
	cfg = decodeCfg(t, out)
	if cfg.Reader != "" {
		t.Fatalf("explicit empty reader = %q, want empty", cfg.Reader)
	}

	// 8. Verify slot precedence in recipient command (CLI -s > AGE_PLUGIN_PIV_SLOT > config).
	svc := pcsctest.Use(t)
	retired2, _ := piv.RetiredSlot(1) // 0x82
	retired3, _ := piv.RetiredSlot(2) // 0x83
	c := pivtest.NewCard()
	c.GenerateKey(retired2, piv.ECCP256)
	c.GenerateKey(retired3, piv.ECCP256)
	insert(svc, "Env Reader", c)

	// AGE_PLUGIN_PIV_SLOT=83 picks slot 83.
	out83, errOut, code := runCLI(t, "--config", customFile, "recipient")
	if code != 0 || errOut != "" || !strings.HasPrefix(out83, "age1tag1") {
		t.Fatalf("recipient with AGE_PLUGIN_PIV_SLOT=83: code=%d out=%q err=%q", code, out83, errOut)
	}
	// Explicit -s 82 overrides AGE_PLUGIN_PIV_SLOT=83 and produces a different recipient.
	out82, errOut, code := runCLI(t, "--config", customFile, "recipient", "-s", "82")
	if code != 0 || errOut != "" || !strings.HasPrefix(out82, "age1tag1") || out82 == out83 {
		t.Fatalf("recipient -s 82: code=%d out82=%q out83=%q err=%q", code, out82, out83, errOut)
	}
}

func TestConfigRejectsForbiddenSecretKeys(t *testing.T) {
	isolateEnv(t)

	for _, key := range []string{"pin", "puk", "admin_key", "management_key", "private_key"} {
		cfgPath := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(cfgPath, []byte(key+": \"123456\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runCLI(t, "--config", cfgPath, "config", "show")
		if code != clierr.ExitUsage || stdout != "" || !strings.Contains(stderr, "must not contain secret key") {
			t.Errorf("secret key %q: code=%d stdout=%q stderr=%q", key, code, stdout, stderr)
		}
	}

	// Missing explicit --config file exits ExitUsage (2).
	_, stderr, code := runCLI(t, "--config", filepath.Join(t.TempDir(), "missing.yaml"), "config", "show")
	if code != clierr.ExitUsage || stderr == "" {
		t.Errorf("missing config: code=%d stderr=%q", code, stderr)
	}
}

func TestPluginFlagNeverReadFromConfigOrEnv(t *testing.T) {
	isolateEnv(t)

	cfgPath := filepath.Join(t.TempDir(), "plugin.yaml")
	if err := os.WriteFile(cfgPath, []byte("age-plugin: identity-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGE_PLUGIN_PIV_AGE_PLUGIN", "identity-v1")

	stdout, stderr, code := runCLI(t, "--config", cfgPath)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "decrypt them on the card") {
		t.Fatalf("root without --age-plugin flag: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// --age-plugin must remain hidden from --help output.
	stdout, _, code = runCLI(t, "--help")
	if code != 0 || strings.Contains(stdout, "--age-plugin") {
		t.Errorf("--help leaked hidden --age-plugin flag: code=%d\n%s", code, stdout)
	}
}

func TestExitCodes(t *testing.T) {
	isolateEnv(t)
	pcsctest.Use(t)

	// Usage errors -> ExitUsage (2).
	for name, args := range map[string][]string{
		"unknown command":       {"bogus"},
		"unknown flag":          {"--not-a-flag"},
		"extra positional arg":  {"list", "extra"},
		"invalid slot":          {"recipient", "--slot", "zz"},
		"non-key-est slot":      {"recipient", "--slot", "9a"},
		"unknown state machine": {"--age-plugin=identity-v9"},
	} {
		stdout, stderr, code := runCLI(t, args...)
		if code != clierr.ExitUsage || stdout != "" || !strings.Contains(stderr, "age-plugin-piv:") {
			t.Errorf("%s: code=%d (want %d) stdout=%q stderr=%q", name, code, clierr.ExitUsage, stdout, stderr)
		}
	}

	// No-card errors -> ExitNoCard (3).
	for name, args := range map[string][]string{
		"list no cards":      {"list"},
		"recipient no cards": {"recipient"},
		"identity no cards":  {"identity"},
	} {
		_, _, code := runCLI(t, args...)
		if code != clierr.ExitNoCard {
			t.Errorf("%s: code=%d, want %d", name, code, clierr.ExitNoCard)
		}
	}

	// Domain classifier checks.
	if got := clierr.ExitCode(pcsc.ErrNoReadersAvailable, agePluginClassifier); got != clierr.ExitNoCard {
		t.Errorf("ErrNoReadersAvailable -> %d, want %d", got, clierr.ExitNoCard)
	}
	if got := clierr.ExitCode(pcsc.ErrNoSmartcard, agePluginClassifier); got != clierr.ExitNoCard {
		t.Errorf("ErrNoSmartcard -> %d, want %d", got, clierr.ExitNoCard)
	}
	if got := clierr.ExitCode(card.ErrNotFound, agePluginClassifier); got != clierr.ExitNoCard {
		t.Errorf("card.ErrNotFound -> %d, want %d", got, clierr.ExitNoCard)
	}
	if got := clierr.ExitCode(piv.ErrVerificationFailed, agePluginClassifier); got != clierr.ExitAuth {
		t.Errorf("piv.ErrVerificationFailed -> %d, want %d", got, clierr.ExitAuth)
	}
	if got := clierr.ExitCode(piv.ErrBlocked, agePluginClassifier); got != clierr.ExitAuth {
		t.Errorf("piv.ErrBlocked -> %d, want %d", got, clierr.ExitAuth)
	}
	if got := clierr.ExitCode(cobrax.ErrHelpShown, agePluginClassifier); got != clierr.ExitUsage || clierr.Reason(cobrax.ErrHelpShown) != "" {
		t.Errorf("ErrHelpShown -> code=%d reason=%q", got, clierr.Reason(cobrax.ErrHelpShown))
	}

	// ExitStatusError from age plugin state machine exits silently without printing "age-plugin-piv:".
	var outBuf, errBuf bytes.Buffer
	code := Execute(t.Context(), []string{"--age-plugin=identity-v1"}, strings.NewReader("-> not-valid-stanza\n"), &outBuf, &errBuf)
	if code == 0 {
		t.Fatalf("malformed plugin stdin exited 0")
	}
	if strings.Contains(errBuf.String(), "age-plugin-piv:") {
		t.Errorf("ExitStatusError should be silent on stderr, got %q", errBuf.String())
	}
}

func TestCompletions(t *testing.T) {
	isolateEnv(t)
	svc := pcsctest.Use(t)
	svc.AddReader("Reader Alpha", nil)
	svc.AddReader("Reader Beta", nil)

	// --slot completes all 21 SP 800-73-5 key-establishment slots with :4.
	for _, sub := range []string{"recipient", "identity"} {
		out, _, code := runCLI(t, "__complete", sub, "--slot", "")
		if code != 0 {
			t.Fatalf("__complete %s --slot: code=%d", sub, code)
		}
		if !strings.Contains(out, "9d\t") || !strings.Contains(out, "82\t") || !strings.Contains(out, "95\t") {
			t.Errorf("__complete %s --slot missing expected slots:\n%s", sub, out)
		}
		if !strings.HasSuffix(strings.TrimSpace(out), ":4") {
			t.Errorf("__complete %s --slot directive not :4:\n%s", sub, out)
		}
	}

	// --reader completes live PC/SC readers with :4.
	out, _, code := runCLI(t, "__complete", "identity", "--reader", "")
	if code != 0 {
		t.Fatalf("__complete identity --reader: code=%d", code)
	}
	if !strings.Contains(out, "Reader Alpha\treader 0") || !strings.Contains(out, "Reader Beta\treader 1") ||
		!strings.HasSuffix(strings.TrimSpace(out), ":4") {
		t.Errorf("__complete identity --reader:\n%s", out)
	}

	// --config completes config file extensions with :8 (FilterFileExt).
	out, _, code = runCLI(t, "__complete", "--config", "")
	if code != 0 || !strings.Contains(out, "yaml") || !strings.Contains(out, "toml") || !strings.Contains(out, "json") ||
		!strings.HasSuffix(strings.TrimSpace(out), ":8") {
		t.Errorf("__complete --config: code=%d\n%s", code, out)
	}

	// --out completes file extensions with :8 (FilterFileExt).
	out, _, code = runCLI(t, "__complete", "recipient", "--out", "")
	if code != 0 || !strings.Contains(out, "txt") || !strings.Contains(out, "pub") || !strings.HasSuffix(strings.TrimSpace(out), ":8") {
		t.Errorf("__complete recipient --out: code=%d\n%s", code, out)
	}
	out, _, code = runCLI(t, "__complete", "identity", "--out", "")
	if code != 0 || !strings.Contains(out, "txt") || !strings.Contains(out, "key") || !strings.HasSuffix(strings.TrimSpace(out), ":8") {
		t.Errorf("__complete identity --out: code=%d\n%s", code, out)
	}

	// config completes subcommand "show" with :4.
	out, _, code = runCLI(t, "__complete", "config", "")
	if code != 0 || !strings.Contains(out, "show\t") || !strings.HasSuffix(strings.TrimSpace(out), ":4") {
		t.Errorf("__complete config: code=%d\n%s", code, out)
	}

	// All NoArgs leaf commands emit NoFileCompletions (:4).
	for _, args := range [][]string{
		{"__complete", "list", ""},
		{"__complete", "recipient", ""},
		{"__complete", "identity", ""},
		{"__complete", "readers", ""},
		{"__complete", "config", "show", ""},
	} {
		out, _, code := runCLI(t, args...)
		if code != 0 || strings.TrimSpace(out) != ":4" {
			t.Errorf("%v: code=%d out=%q, want ':4'", args, code, out)
		}
	}
}
