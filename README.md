# age-plugin-piv

An [age](https://age-encryption.org) plugin for the keys on PIV cards: a
file is encrypted to a card's Key Management Key (slot 9D), and decrypted on
the card, which never gives the key up. It runs on Linux, macOS and Windows,
through the PC/SC service.

## Use

```
age-plugin-piv readers                       # attached smartcard readers and their indices
age-plugin-piv list                          # the keys age can use, on the cards in the readers
age-plugin-piv recipient -o recipient.txt    # age1tag1…, of the key in 9D; -s/--slot, -r/--reader
age-plugin-piv identity -o identity.txt      # AGE-PLUGIN-PIV-1…, the same key's
age-plugin-piv config show                   # active config file and resolved non-secret settings
age -R recipient.txt -o secret.age secret    # no plugin, no card
age -d -i identity.txt secret.age            # on the card, with its PIN
age -e -i identity.txt -o secret.age secret  # to yourself, through the plugin
```

- **Keys.** age uses a key management key: slot 9D, or a retired one, 82 to
  95, as PIV gives key establishment to those alone. It must be P-256, and
  its certificate in the slot, which is where its public key is read from:
  SP 800-73-5 has no command that reads one. A card piv-pki enrolls has one
  in 9D; on another, `piv key generate 9d --selfsign "CN=…"` makes one.
- **Recipients.** The recipient is age's own tagged P-256 recipient,
  `age1tag1…`: age 1.3 and later encrypts to it by itself, so whoever
  encrypts needs neither the plugin nor the card. The file key is sealed
  with HPKE, and a 4-byte tag of the recipient tells the plugin which
  stanzas are the card's without it. The plugin reads age 1.4's
  `p256tagv2` stanzas and age 1.3's `p256tag`. A PIV card has no ML-KEM,
  so its recipient cannot be post-quantum: age warns that a file encrypted
  to it alone could be decrypted by a future quantum computer.
- **Identities.** An identity names a key, by its slot and its public key,
  not a card: any card in any reader that holds the key decrypts with it.
  It is no secret, as the key never leaves the card.
- **Readers & configuration.** Pass `-r`/`--reader` (exact name,
  case-insensitive substring, or 0-based index from `age-plugin-piv readers`),
  set `AGE_PLUGIN_PIV_READER` (or `PIV_READER`), or store non-secret defaults
  (`reader`, `slot`) in `~/.config/age-plugin-piv/config.yaml` (or `--config`).
  When a reader is configured, plugin decryption only touches matching readers.
  Secret keys such as `pin` or `puk` are refused in config files. Shell
  completions are available via `age-plugin-piv completion [bash|zsh|fish|powershell]`.
- **The PIN.** The card is asked first without one; where it wants one,
  age asks for it, and the card is reset after, so that the PIN is not left
  verified. Where no card holds the key, age asks for it to be inserted, or
  skipped, to try its other identities.

## Install

From a [release](https://github.com/smartcard-go/age-plugin-piv/releases):
an archive for Linux, macOS or Windows, on x86_64 or arm64, or a `.deb` or
`.rpm` package. Each download's provenance is signed:

```
gh attestation verify age-plugin-piv_Linux_x86_64.tar.gz --owner smartcard-go
```

Or with Go:

```
go install github.com/smartcard-go/age-plugin-piv/cmd/age-plugin-piv@latest
```

age finds the plugin by its name on the `PATH`.

## Layout

| Package | What it is |
|---|---|
| `cmd/age-plugin-piv` | the command, and the plugin age runs, through age's plugin SDK |
| `internal/identity` | the identity, its recipient, and the decryption of p256tag stanzas |
| `internal/card` | the keys on the cards in the readers, and the key agreement on the card |

## Development

```
make test    # with the race detector
make vet     # for Linux, macOS and Windows
make lint
make tidy    # the module's and the tools' go.mod
```

CI runs the tests on Linux and Windows, and vets every platform there.
`make release` tags the next version on `main`, as svu works it out, and
pushes the tag; the release workflow runs CI on it, then publishes the
archives and packages with GoReleaser.
