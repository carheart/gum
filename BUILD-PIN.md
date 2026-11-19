# Reproducible build of gum (Keys backend fork)

This is the recipe of one exact command. Its hash is NOT the hash of a release binary: releases are built by
`apps/gum/.goreleaser.yaml` with `-ldflags '-s -w -X main.version=...'` and the patched Go toolchain (1.26.11 in
`.github/workflows/release.yml`), so they differ by design.

Build from the `apps/gum` directory, with the toolchain named exactly (`apps/gum/go.mod` says `go 1.26.0`, a
minimum with no `toolchain` line, so `GOTOOLCHAIN=auto` would use any newer local Go and give another hash):

```
cd apps/gum
GOTOOLCHAIN=go1.26.0 go version        # must print: go version go1.26.0 linux/amd64
GOTOOLCHAIN=go1.26.0 CGO_ENABLED=0 go build -trimpath -o <out> ./cmd/gum
sha256sum <out>
```

- Code commit: `9a127c6` (branch `sadlc/134-gum-keys`). A later commit that changes nothing under `apps/gum`
  keeps the hash.
- Platform: linux/amd64. No `-ldflags`, no version stamp.
- Expected sha256 of `<out>`: `60facff1b04da70acd613603b641806df381fa6ab1b86a91126c47749405813e` (42736455 bytes).
- Previous pin (code commit `706a86c`, rebuilt unchanged on `2fe3776`):
  `4861aa61e23e7a5e712d9581969c37371e47cc0e3f9ecdd0cb117d33cab1cb4e` (42737271 bytes). It changed because round 2
  touched non-test code under `apps/gum`.

Checked: two builds into two fresh files, and one with `-buildvcs=false`, gave the same hash. For contrast, on
`2fe3776` the same command with `GOTOOLCHAIN=go1.26.11` gives
`45db101d46f36bb20abe28b934d4037248c37d5eba3f0ed6892683c173d37997`, and `GOTOOLCHAIN=go1.26.0` with
`-ldflags='-s -w'` gives `093536c0fa1a4b48f31efd23ffcd66c86ad5a156d26b95d4b7c335ecd51a178b`: another toolchain or other flags change the hash.
