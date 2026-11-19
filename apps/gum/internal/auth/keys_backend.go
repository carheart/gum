package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// KeysKeyring is a KeyringBackend that stores every secret in the AI Wiki Keys
// app by running its CLI: `keys get|set --replace|remove <app>/<name>`. The
// secret value travels on stdin only, never in argv, environment or logs.
//
// Keys names are [a-z][a-z0-9_-]{0,40} (NAME_RE) and values are 8..1024
// printable ASCII characters without space (VALUE_RE), the verbs are get, set
// [--replace] and remove, and an absent key exits 3. Source: the real CLI code,
// apps/keys/src/names.mjs, cli.mjs and errors.mjs of the AI Wiki mono
// repository, read on 2026-11-19. FR-11 of the 134 requirements records only
// the verbs, --replace, exit 3 and the 1024 cap. The CLI was read, not run: no
// recorded live probe backs the contract yet (the tests use a stub). gum keys
// contain dots and values are JSON blobs, so:
//   - the gum key maps to a Keys name deterministically (keysName: readable
//     prefix plus a hash of the whole key, so two keys never collide);
//   - the value is base64url-encoded behind a fixed prefix and split into
//     numbered chunks `<name>-0..n-1`; the head key `<name>` holds the count
//     and is written after the chunks, so a head never names a chunk that was
//     not written yet.
//
// What does NOT hold: Set is not atomic. Overwriting a value rewrites the
// chunks in place before the head, so a Get that runs at the same time, or
// after a Set that failed part-way, can read new chunks next to old ones.
// A failed Set returns an error; callers must not treat the stored value as
// intact after one. Locking across processes is OPEN-21.
//
// Trust boundary: the keys executable is whatever GUM_KEYS_BIN names or PATH
// finds, and it receives every secret on stdin and the full environment.
// Whoever controls gum's environment or PATH can already read the user's
// files, so both are inside the boundary; the path is checked, not trusted.
//
// Timeouts: one deadline covers a whole Get, Set or Delete (every chunk call
// shares it). The direct child of a timed-out call is killed; a grandchild it
// forked may outlive the call (WaitDelay only bounds the wait for its pipe).
// This backend does not latch like the OS keychain wrapper does.
type KeysKeyring struct {
	app  string
	mode keyringMode
}

const (
	keysBinName    = "keys"
	keysExitAbsent = 3
	// keysChunkPrefix makes every stored value at least 8 characters, even for
	// an empty secret.
	keysChunkPrefix = "gumkeys-v1:"
	keysHeadPrefix  = "gumkeys-v1-n"
	// keysChunkRaw is the raw bytes per chunk: base64url of 759 bytes is 1012
	// characters; with the 11-character prefix a chunk is 1023 <= 1024.
	keysChunkRaw = 759
	// keysWaitDelay bounds how long a killed call waits for a grandchild that
	// still holds the output pipe (a `keys` launcher script that forks).
	keysWaitDelay = 250 * time.Millisecond
	// keysMaxChunks bounds a value (about 24 KiB) with a named error.
	keysMaxChunks = 32
)

func newKeysKeyring(app string, mode keyringMode) *KeysKeyring {
	return &KeysKeyring{app: app, mode: mode}
}

// keysName maps a gum keyring key to a Keys name: "g-" + up to 14 readable
// characters + "-" + 20 hex of sha256(key). Max 37 chars, leaving room for the
// "-NN" chunk suffix inside the 41-character limit.
func keysName(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(key) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
		if b.Len() >= 14 {
			break
		}
	}
	prefix := strings.Trim(b.String(), "-")
	sum := sha256.Sum256([]byte(key))
	return "g-" + prefix + "-" + hex.EncodeToString(sum[:10])
}

func (k *KeysKeyring) id(name string) string { return k.app + "/" + name }

func keysUnavailable(op string, cause error) *AuthError {
	return &AuthError{
		Code:             "AUTH_KEYCHAIN_UNAVAILABLE",
		HumanRemediation: "keys CLI failed: " + op + ": " + cause.Error(),
		Cause:            cause,
	}
}

// KeysBinEnv names the absolute path of the keys launcher. When set and
// non-empty it is used as is (no PATH lookup, no fallback); when unset or empty
// `keys` is looked up on PATH.
const KeysBinEnv = "GUM_KEYS_BIN"

// resolveBin returns the keys executable: GUM_KEYS_BIN when set (it must be an
// absolute path to an existing executable regular file), else a PATH lookup.
func (k *KeysKeyring) resolveBin() (string, error) {
	if v, set := os.LookupEnv(KeysBinEnv); set && v != "" {
		if !filepath.IsAbs(v) {
			return "", fmt.Errorf("%s must be an absolute path", KeysBinEnv)
		}
		fi, err := os.Stat(v)
		if err != nil {
			return "", fmt.Errorf("%s does not name an existing file", KeysBinEnv)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("%s must name an executable regular file", KeysBinEnv)
		}
		return v, nil
	}
	path, err := exec.LookPath(keysBinName)
	if err != nil {
		return "", errors.New("keys CLI not found on PATH")
	}
	return path, nil
}

// run executes one keys call. stdin is the secret for set, else empty. It
// returns stdout and the exit code (-1 when the process did not run).
func (k *KeysKeyring) run(ctx context.Context, op string, stdin string, args ...string) (string, int, error) {
	if ctx.Err() != nil {
		return "", -1, keychainTimedOut(k.mode)
	}
	path, err := k.resolveBin()
	if err != nil {
		return "", -1, keysUnavailable(op, err)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = keysWaitDelay
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	// stderr is not captured: it may carry detail we must not log.
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return "", -1, keychainTimedOut(k.mode)
	}
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			return "", ee.ExitCode(), nil
		}
		return "", -1, keysUnavailable(op, errors.New("could not run keys"))
	}
	return out.String(), 0, nil
}

// getRaw reads one Keys entry; found=false when keys exits 3.
func (k *KeysKeyring) getRaw(ctx context.Context, name string) (string, bool, error) {
	out, code, err := k.run(ctx, "get", "", "get", k.id(name))
	if err != nil {
		return "", false, err
	}
	switch code {
	case 0:
		return strings.TrimRight(out, "\r\n"), true, nil
	case keysExitAbsent:
		return "", false, nil
	default:
		return "", false, keysUnavailable("get", fmt.Errorf("exit %d", code))
	}
}

func (k *KeysKeyring) setRaw(ctx context.Context, name, value string) error {
	_, code, err := k.run(ctx, "set", value, "set", k.id(name), "--replace")
	if err != nil {
		return err
	}
	if code != 0 {
		return keysUnavailable("set", fmt.Errorf("exit %d", code))
	}
	return nil
}

func (k *KeysKeyring) deleteRaw(ctx context.Context, name string) error {
	_, code, err := k.run(ctx, "delete", "", "remove", k.id(name))
	if err != nil {
		return err
	}
	if code != 0 && code != keysExitAbsent {
		return keysUnavailable("delete", fmt.Errorf("exit %d", code))
	}
	return nil
}

func chunkName(name string, i int) string { return name + "-" + strconv.Itoa(i) }

// headCount reads the chunk count of a stored value. A malformed head is an
// error, not "absent".
func (k *KeysKeyring) headCount(ctx context.Context, name string) (int, bool, error) {
	h, found, err := k.getRaw(ctx, name)
	if err != nil || !found {
		return 0, false, err
	}
	n, perr := strconv.Atoi(strings.TrimPrefix(h, keysHeadPrefix))
	if !strings.HasPrefix(h, keysHeadPrefix) || perr != nil || n < 1 || n > keysMaxChunks {
		return 0, false, keysUnavailable("get", errors.New("stored entry is not a gum entry"))
	}
	return n, true, nil
}

// knownChunks is the number of chunks to clear for name: the head's count, or
// every possible chunk when the head is unreadable or foreign.
func (k *KeysKeyring) knownChunks(ctx context.Context, name string) (n int, found bool) {
	n, found, err := k.headCount(ctx, name)
	if err != nil {
		return keysMaxChunks, true
	}
	return n, found
}

// bounded returns a context carrying the one deadline of a Get, Set or Delete.
func (k *KeysKeyring) bounded() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), k.mode.bound())
}

// Get returns the stored value, or ("", nil) when absent.
func (k *KeysKeyring) Get(key string) (string, error) {
	ctx, cancel := k.bounded()
	defer cancel()
	name := keysName(key)
	n, found, err := k.headCount(ctx, name)
	if err != nil || !found {
		return "", err
	}
	var raw []byte
	for i := 0; i < n; i++ {
		c, ok, err := k.getRaw(ctx, chunkName(name, i))
		if err != nil {
			return "", err
		}
		if !ok || !strings.HasPrefix(c, keysChunkPrefix) {
			return "", keysUnavailable("get", errors.New("entry is incomplete"))
		}
		part, derr := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(c, keysChunkPrefix))
		if derr != nil {
			return "", keysUnavailable("get", errors.New("entry is corrupt"))
		}
		raw = append(raw, part...)
	}
	return string(raw), nil
}

// Set stores value: chunks first, head (the count) last, then any chunks left
// over from a longer earlier value.
func (k *KeysKeyring) Set(key, value string) error {
	ctx, cancel := k.bounded()
	defer cancel()
	name := keysName(key)
	data := []byte(value)
	n := (len(data) + keysChunkRaw - 1) / keysChunkRaw
	if n == 0 {
		n = 1
	}
	if n > keysMaxChunks {
		return keysUnavailable("set", fmt.Errorf("value too large for Keys (%d bytes, max %d)", len(data), keysMaxChunks*keysChunkRaw))
	}
	oldN, _ := k.knownChunks(ctx, name)
	for i := 0; i < n; i++ {
		end := (i + 1) * keysChunkRaw
		if end > len(data) {
			end = len(data)
		}
		part := data[i*keysChunkRaw : end]
		if err := k.setRaw(ctx, chunkName(name, i), keysChunkPrefix+base64.RawURLEncoding.EncodeToString(part)); err != nil {
			return err
		}
	}
	if err := k.setRaw(ctx, name, keysHeadPrefix+strconv.Itoa(n)); err != nil {
		return err
	}
	for i := n; i < oldN; i++ {
		if err := k.deleteRaw(ctx, chunkName(name, i)); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes every chunk, then the head. Absent is not an error.
func (k *KeysKeyring) Delete(key string) error {
	ctx, cancel := k.bounded()
	defer cancel()
	name := keysName(key)
	n, found := k.knownChunks(ctx, name)
	if found {
		for i := 0; i < n; i++ {
			if err := k.deleteRaw(ctx, chunkName(name, i)); err != nil {
				return err
			}
		}
	}
	return k.deleteRaw(ctx, name)
}

var _ KeyringBackend = (*KeysKeyring)(nil)
