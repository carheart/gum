# Reproducible build of gum (Keys backend fork)

Build from the `apps/gum` directory:

```
cd apps/gum
GOTOOLCHAIN=auto CGO_ENABLED=0 go build -trimpath -o <out> ./cmd/gum
```

- Go: `go version go1.26.0 linux/amd64` (`GOTOOLCHAIN=auto` fetches the toolchain pinned in `go.mod`).
- Code commit: `706a86cb57b065fc66ed18be5327d61ded8312a1` (branch `sadlc/134-gum-keys`). This file is added
  in the next commit and changes nothing under `apps/gum`.
- Platform: linux/amd64.
- Expected sha256 of `<out>`: `4861aa61e23e7a5e712d9581969c37371e47cc0e3f9ecdd0cb117d33cab1cb4e` (42737271 bytes).

Two builds into two fresh temp directories gave the same hash (also with `-buildvcs=false`), so the binary does
not depend on the output path. Compare with `sha256sum <out>`.
