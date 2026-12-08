# age-plugin-piv

An [age](https://age-encryption.org) plugin for the keys on PIV cards: a
file is encrypted to a card's Key Management Key (slot 9D), and decrypted on
the card, which never gives the key up. It runs on Linux, macOS and Windows,
through the PC/SC service.

It is being built: the command does nothing yet.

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
| `cmd/age-plugin-piv` | the command, and the plugin age runs |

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
