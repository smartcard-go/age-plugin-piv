# age runs plugins on each of these, and PC/SC is on each.
OSES := darwin linux windows

.PHONY: generate vet test cover vuln licenses notices lint tidy release

generate:
	go generate ./...

# vet each platform the plugin runs on.
vet:
	@for os in $(OSES); do GOOS=$$os go vet ./... || exit 1; done

test:
	go test -race ./...

cover:
	go test -cover ./...

# Needs the network, for the vulnerability database.
vuln:
	govulncheck ./...

# LicenseRef-uthash is what go-licenses calls the one-clause BSD license of
# fiat-crypto's code in filippo.io/nistec/internal/fiat, which age's tagged
# recipients use: the two texts are all but the same.
LICENSES_ALLOWED := Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,MIT,LicenseRef-uthash

# The organization's own modules are not third parties: their license is
# LICENSE.
OWN := github.com/smartcard-go

# Every dependency's license must be one this project may ship under.
licenses:
	@tool=$$(go tool -modfile=tools/go.mod -n go-licenses); \
	for os in $(OSES); do \
		GOOS=$$os GOARCH=amd64 $$tool check ./... --ignore $(OWN) --allowed_licenses=$(LICENSES_ALLOWED) || exit 1; \
	done

# The license texts that go with the released binaries: MIT and Apache-2.0 both
# ask for them to be shipped alongside. Each OS links a different set, Windows
# golang.org/x/sys among them, so every OS's are gathered into one tree.
# go-licenses will not save a license it does not know, as fiat-crypto's is to
# it: its text, in the package's README, is copied in by hand.
FIAT := filippo.io/nistec/internal/fiat

notices:
	@tool=$$(go tool -modfile=tools/go.mod -n go-licenses); tmp=$$(mktemp -d); \
	rm -rf $(CURDIR)/THIRD_PARTY_LICENSES; \
	for os in $(OSES); do \
		GOOS=$$os GOARCH=amd64 $$tool save ./cmd/age-plugin-piv --ignore $(OWN) --ignore $(FIAT) --save_path=$$tmp/$$os --force || exit 1; \
		chmod -R u+w $$tmp/$$os; \
		mkdir -p $(CURDIR)/THIRD_PARTY_LICENSES && cp -R $$tmp/$$os/. $(CURDIR)/THIRD_PARTY_LICENSES/ || exit 1; \
	done; \
	rm -rf $$tmp; \
	mkdir -p $(CURDIR)/THIRD_PARTY_LICENSES/$(FIAT) && \
	cp "$$(go list -f '{{.Dir}}' $(FIAT))/README" $(CURDIR)/THIRD_PARTY_LICENSES/$(FIAT)/README && \
	chmod u+w $(CURDIR)/THIRD_PARTY_LICENSES/$(FIAT)/README

lint:
	golangci-lint run ./...

tidy:
	go mod tidy
	cd tools && go mod tidy

# Tag the next version on main and push it, which starts the release workflow.
# BUMP is next (the default: what svu works out from the commits, at least a
# patch), or patch, minor or major. The tag is lightweight, so it carries no
# tagger name or address.
BUMP ?= next

release:
	@test "$$(git branch --show-current)" = main || { echo "release from main" >&2; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "the working tree has changes" >&2; exit 1; }
	@git fetch --quiet --tags origin main
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "main differs from origin/main: pull or push first" >&2; exit 1; }
	@tag=$$(go tool -modfile=tools/go.mod svu $(BUMP)) && \
	echo "tagging $$tag at $$(git rev-parse --short HEAD)" && \
	git tag "$$tag" && git push origin "$$tag"
