package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The stub `keys` stands in for the real CLI (no network, no real store). It
// enforces the same rules as apps/keys: name and value shape, --replace, exit 3
// for a missing key. It logs argv, its environment and stdin so tests can
// prove where a planted secret does and does not appear.
const keysStubScript = `#!/bin/sh
D="$KEYS_STUB_DIR"
echo "$*" >> "$D/argv.log"
[ -n "$KEYS_STUB_RECORD_ENV" ] && env >> "$D/env.log"
f="$D/store/$(printf %s "$2" | tr / _)"
[ -n "$KEYS_STUB_LEAK_HOME" ] && echo leak > "$HOME/leaked"
printf %s "$2" | grep -Eq '^[a-z][a-z0-9-]{0,40}/[a-z][a-z0-9_-]{0,40}$' || exit 1
# HANG: block until killed; exec leaves no child behind. GRANDCHILD: a child
# that outlives the killed shell and keeps stdout open (its pid is recorded so
# the test can end it). SLEEP (below): a slow call that then completes.
[ -n "$KEYS_STUB_HANG" ] && exec sleep "$KEYS_STUB_HANG"
[ -n "$KEYS_STUB_GRANDCHILD" ] && { sleep "$KEYS_STUB_GRANDCHILD" & echo $! > "$D/grandchild.pid"; wait; }
case "$1" in
get)
  [ -f "$f" ] || exit 3
  [ -n "$KEYS_STUB_SLEEP" ] && sleep "$KEYS_STUB_SLEEP"
  [ -n "$KEYS_STUB_FAIL" ] && exit "$KEYS_STUB_FAIL"
  cat "$f" ;;
set)
  [ -n "$KEYS_STUB_SLEEP" ] && sleep "$KEYS_STUB_SLEEP"
  [ -n "$KEYS_STUB_FAIL" ] && exit "$KEYS_STUB_FAIL"
  [ -n "$KEYS_STUB_SET_FAIL_ID" ] && [ "$2" = "$KEYS_STUB_SET_FAIL_ID" ] && exit 5
  cat > "$D/in.tmp"
  [ -n "$KEYS_STUB_LEAK_ARGV" ] && cat "$D/in.tmp" >> "$D/argv.log"
  [ -n "$KEYS_STUB_RECORD_ENV" ] && { cat "$D/in.tmp"; echo; } >> "$D/stdin.log"
  # length via wc: a {8,1024} regex is very slow in some grep builds
  n=$(wc -c < "$D/in.tmp")
  { LC_ALL=C grep -Eq '^[!-~]+$' "$D/in.tmp" && [ "$n" -ge 8 ] && [ "$n" -le 1024 ]; } || exit 1
  if [ -f "$f" ] && [ "$3" != "--replace" ]; then exit 4; fi
  mv "$D/in.tmp" "$f"
  echo "SET $2" >> "$D/order.log" ;;
remove)
  [ -f "$f" ] || exit 3
  [ -n "$KEYS_STUB_SLEEP" ] && sleep "$KEYS_STUB_SLEEP"
  [ -n "$KEYS_STUB_REMOVE_FAIL" ] && exit "$KEYS_STUB_REMOVE_FAIL"
  rm "$f" ;;
*) exit 1 ;;
esac
`

// hangGuard is the one generous wall-clock limit of the timeout tests: it only
// proves a call did not hang, never how close to its bound it returned.
const hangGuard = 10 * time.Second

type keysStub struct{ dir string }

func newKeysStub(t *testing.T) *keysStub {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the keys stub is a POSIX sh script; no recorded live probe against the real Keys CLI exists; gum releases and CI build only linux and darwin")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{bin, filepath.Join(dir, "store")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "keys"), []byte(keysStubScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KEYS_STUB_DIR", dir)
	// One deadline covers a whole Get/Set/Delete and a shell-stub call is slow
	// (a 32-chunk Set is 34 calls): give ordinary tests room. Timeout tests
	// set their own bound after this.
	t.Setenv(keyringTimeoutEnv, "120s")
	return &keysStub{dir: dir}
}

func (s *keysStub) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func (s *keysStub) stored(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(s.dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// putStored writes a raw entry into the stub store, as if another tool had.
func (s *keysStub) putStored(t *testing.T, app, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "store", app+"_"+name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// secretLeakReport returns "" when the planted secret appears on stdin and
// nowhere in argv or env; otherwise it says where it leaked. The stub must
// have run with KEYS_STUB_RECORD_ENV set.
func secretLeakReport(s *keysStub, t *testing.T, secret string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString([]byte(secret))
	for _, f := range []string{"argv.log", "env.log"} {
		body := s.read(t, f)
		if body == "" {
			return f + " is empty: the stub did not record"
		}
		for _, needle := range []string{secret, enc, enc[:30]} {
			if strings.Contains(body, needle) {
				return "secret material found in " + f
			}
		}
	}
	if !strings.Contains(s.read(t, "stdin.log"), enc) {
		return "secret (base64url form) missing from stdin"
	}
	return ""
}

func testKeys(app string) *KeysKeyring { return newKeysKeyring(app, keyringInteractive) }

func randPrintable(n int, seed int64) string {
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(0x21 + r.Intn(0x7e-0x21+1))
	}
	return string(b)
}

// realisticGrant builds a blob shaped like byoGrant for a multi-scope grant.
func realisticGrant(nScopes int) string {
	scopes := []string{}
	for i := 0; i < nScopes; i++ {
		scopes = append(scopes, fmt.Sprintf("https://www.googleapis.com/auth/service%02d.readonly", i))
	}
	blob, _ := json.Marshal(byoGrant{
		RefreshToken: "1//" + randPrintable(100, 7),
		Scopes:       scopes,
		Subject:      "someone.with.a.long.address@example-workspace-domain.com",
	})
	return string(blob)
}

func TestKeysKeyringRoundTripAcrossSizes(t *testing.T) {
	newKeysStub(t)
	kb := testKeys("app-a")
	cases := map[string]string{
		"one char (below Keys 8-char floor)": "x",
		"empty":                              "",
		"short token":                        "abcdefgh",
		"one chunk exact boundary":           randPrintable(keysChunkRaw, 1),
		"two chunks (boundary + 1)":          randPrintable(keysChunkRaw+1, 2),
		"three chunks":                       randPrintable(3*keysChunkRaw-5, 3),
		"unicode json":                       `{"subject":"zoë@exämple.com","n":"日本語"}`,
		"newline-joined vault index":         "gum.gum_oauth.a.b\ngum.gum_oauth.c.d",
		"largest allowed":                    randPrintable(keysMaxChunks*keysChunkRaw, 4),
		"realistic 3 scope grant":            realisticGrant(3),
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			key := "gum.byo_oauth.0123456789abcdef"
			if err := kb.Set(key, want); err != nil {
				t.Fatalf("set: %v", err)
			}
			got, err := kb.Get(key)
			if err != nil || got != want {
				t.Fatalf("round trip: err=%v len(got)=%d len(want)=%d", err, len(got), len(want))
			}
			if err := kb.Delete(key); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Measurement behind the chunking: a realistic multi-scope grant encodes to
// more than the 1024-character Keys cap, so a single value would be refused.
func TestKeysKeyringRealisticGrantExceedsOneValue(t *testing.T) {
	blob := realisticGrant(12)
	encoded := keysChunkPrefix + base64.RawURLEncoding.EncodeToString([]byte(blob))
	t.Logf("12-scope grant: json=%d bytes, one encoded value=%d chars (cap 1024)", len(blob), len(encoded))
	if len(encoded) <= 1024 {
		t.Fatalf("expected the realistic grant to exceed the cap, got %d", len(encoded))
	}
	newKeysStub(t)
	kb := testKeys("app-a")
	if err := kb.Set("gum.byo_oauth.0123456789abcdef", blob); err != nil {
		t.Fatalf("chunked set must succeed: %v", err)
	}
}

func TestKeysKeyringGetAbsentIsEmptyNoError(t *testing.T) {
	newKeysStub(t)
	got, err := testKeys("app-a").Get("gum.api_key.nothing")
	if got != "" || err != nil {
		t.Fatalf("got (%q,%v), want (\"\",nil)", got, err)
	}
}

func TestKeysKeyringDeleteAbsentIsNil(t *testing.T) {
	newKeysStub(t)
	if err := testKeys("app-a").Delete("gum.api_key.nothing"); err != nil {
		t.Fatalf("delete of absent: %v", err)
	}
}

func TestKeysKeyringOverwriteWithShorterValueDropsOldChunks(t *testing.T) {
	s := newKeysStub(t)
	kb := testKeys("app-a")
	key := "gum.byo_oauth.0123456789abcdef"
	long := randPrintable(3*keysChunkRaw, 11)
	if err := kb.Set(key, long); err != nil {
		t.Fatal(err)
	}
	if n := len(s.stored(t)); n != 4 {
		t.Fatalf("3 chunks + head = 4 entries, got %d", n)
	}
	if err := kb.Set(key, "shorter-value"); err != nil {
		t.Fatal(err)
	}
	got, err := kb.Get(key)
	if err != nil || got != "shorter-value" {
		t.Fatalf("got (%q,%v), want shorter-value", got, err)
	}
	if n := len(s.stored(t)); n != 2 {
		t.Fatalf("1 chunk + head = 2 entries after overwrite, got %v", s.stored(t))
	}
}

func TestKeysKeyringDeleteRemovesEveryChunkAndHead(t *testing.T) {
	s := newKeysStub(t)
	kb := testKeys("app-a")
	key := "gum.byo_oauth.0123456789abcdef"
	if err := kb.Set(key, randPrintable(3*keysChunkRaw, 12)); err != nil {
		t.Fatal(err)
	}
	if err := kb.Set("gum.api_key.other", "other-secret-1"); err != nil {
		t.Fatal(err)
	}
	if err := kb.Delete(key); err != nil {
		t.Fatal(err)
	}
	if left := s.stored(t); len(left) != 2 {
		t.Fatalf("only the other key (chunk+head) may remain, got %v", left)
	}
	if got, _ := kb.Get(key); got != "" {
		t.Fatalf("deleted key still readable")
	}
	if got, _ := kb.Get("gum.api_key.other"); got != "other-secret-1" {
		t.Fatalf("delete touched another key")
	}
}

func TestKeysKeyringHeadCountIsWrittenLast(t *testing.T) {
	s := newKeysStub(t)
	key := "gum.byo_oauth.0123456789abcdef"
	if err := testKeys("app-a").Set(key, randPrintable(3*keysChunkRaw, 13)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(s.read(t, "order.log")), "\n")
	want := []string{"SET app-a/" + chunkName(keysName(key), 0), "SET app-a/" + chunkName(keysName(key), 1), "SET app-a/" + chunkName(keysName(key), 2), "SET app-a/" + keysName(key)}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("write order\n got %v\nwant %v", lines, want)
	}
}

var keysNameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,40}$`)

func TestKeysNameIsDeterministicValidAndCollisionFree(t *testing.T) {
	// Real key shapes plus many generated ones that share long prefixes.
	keys := []string{
		"gum.byo_oauth.0123456789abcdef", "gum.byo_oauth.0123456789abcdee",
		"gum.byo_oauth_client.default", "gum.byo_oauth_client.work",
		"gum.api_key.default", "gum.api_key.work", "gum.google_ads.developer_token.default",
		"gum.gum_oauth._index", "gum.gum_oauth._subject.aabbccdd", "gum.gum_oauth.AB.cd",
		"gum.gum-oauth.ab.cd", "gum.gum_oauth.ab.cd", "gum_gum_oauth_ab_cd", "GUM.API_KEY.DEFAULT",
		"gum.api_key.a.b", "gum.api_key.a_b", "gum.api_key.a-b", strings.Repeat("x", 300),
		strings.Repeat("x", 301), "", "...", "..", "-", "日本語",
	}
	for i := 0; i < 5000; i++ {
		keys = append(keys, fmt.Sprintf("gum.gum_oauth.%016x.%016x", i, i*7919))
	}
	seen := map[string]string{}
	for _, k := range keys {
		n := keysName(k)
		if n != keysName(k) {
			t.Fatalf("not deterministic for %q", k)
		}
		if !keysNameRE.MatchString(n) {
			t.Fatalf("invalid Keys name %q for %q", n, k)
		}
		for i := 0; i < keysMaxChunks; i++ {
			if c := chunkName(n, i); !keysNameRE.MatchString(c) {
				t.Fatalf("invalid chunk name %q", c)
			}
		}
		if prev, ok := seen[n]; ok && prev != k {
			t.Fatalf("collision: %q and %q -> %q", prev, k, n)
		}
		seen[n] = k
	}
	if keysName("gum.api_key.a.b") == keysName("gum.api_key.a_b") {
		t.Fatal("punctuation variants must not collide")
	}
}

func TestKeysKeyringSecretOnStdinNeverArgvOrEnv(t *testing.T) {
	s := newKeysStub(t)
	t.Setenv("KEYS_STUB_RECORD_ENV", "1")
	secret := "PLANTED" + randPrintable(40, 21)
	if err := testKeys("app-a").Set("gum.byo_oauth.0123456789abcdef", secret); err != nil {
		t.Fatal(err)
	}
	if r := secretLeakReport(s, t, secret); r != "" {
		t.Fatal(r)
	}
	if got, _ := testKeys("app-a").Get("gum.byo_oauth.0123456789abcdef"); got != secret {
		t.Fatal("round trip failed")
	}
	// argv carries only verb, id and --replace.
	for _, line := range strings.Split(strings.TrimSpace(s.read(t, "argv.log")), "\n") {
		if !regexp.MustCompile(`^(get|set|remove) app-a/g-[a-z0-9-]+(-\d+)?( --replace)?$`).MatchString(line) {
			t.Fatalf("unexpected argv: %q", line)
		}
	}
}

func TestKeysKeyringNamedErrorsAndNoFallback(t *testing.T) {
	t.Run("keys CLI missing", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, err := testKeys("app-a").Get("gum.api_key.x")
		var ae *AuthError
		if !errors.As(err, &ae) || ae.Code != "AUTH_KEYCHAIN_UNAVAILABLE" || !strings.Contains(ae.HumanRemediation, "keys CLI not found") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("keys fails with exit 5", func(t *testing.T) {
		s := newKeysStub(t)
		kb := testKeys("app-a")
		if err := kb.Set("gum.api_key.x", "secret-value-1"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KEYS_STUB_FAIL", "5")
		_, gerr := kb.Get("gum.api_key.x")
		serr := kb.Set("gum.api_key.y", "secret-value-2")
		for _, err := range []error{gerr, serr} {
			var ae *AuthError
			if !errors.As(err, &ae) || ae.Code != "AUTH_KEYCHAIN_UNAVAILABLE" || !strings.Contains(ae.HumanRemediation, "keys CLI failed") {
				t.Fatalf("got %v", err)
			}
		}
		if len(s.stored(t)) != 2 {
			t.Fatalf("a failed set must not write: %v", s.stored(t))
		}
	})
	t.Run("value too large", func(t *testing.T) {
		s := newKeysStub(t)
		err := testKeys("app-a").Set("gum.api_key.x", randPrintable(keysMaxChunks*keysChunkRaw+1, 5))
		var ae *AuthError
		if !errors.As(err, &ae) || ae.Code != "AUTH_KEYCHAIN_UNAVAILABLE" || !strings.Contains(ae.HumanRemediation, "value too large") {
			t.Fatalf("got %v", err)
		}
		if got := s.stored(t); len(got) != 0 {
			t.Fatalf("an oversized value must write nothing, stored %v", got)
		}
		if log := s.read(t, "argv.log"); log != "" {
			t.Fatalf("an oversized value must not run keys at all, argv: %q", log)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		newKeysStub(t)
		kb := testKeys("app-a")
		if err := kb.Set("gum.api_key.x", "secret-value-1"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KEYS_STUB_HANG", "30")
		t.Setenv(keyringTimeoutEnv, "300ms")
		start := time.Now()
		_, err := kb.Get("gum.api_key.x")
		if !errors.Is(err, ErrKeychainTimeout) {
			t.Fatalf("got %v", err)
		}
		// Hang guard only (the stub would block 30 s): not a timing assertion.
		if d := time.Since(start); d > hangGuard {
			t.Fatalf("a timed-out call took %s; it hung", d)
		}
	})
	t.Run("timeout with a grandchild holding the pipe", func(t *testing.T) {
		s := newKeysStub(t)
		kb := testKeys("app-a")
		if err := kb.Set("gum.api_key.x", "secret-value-1"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KEYS_STUB_GRANDCHILD", "8")
		t.Setenv(keyringTimeoutEnv, "300ms")
		// End the grandchild when the test ends (it is not ours to leave).
		t.Cleanup(func() {
			if b, err := os.ReadFile(filepath.Join(s.dir, "grandchild.pid")); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
					if p, err := os.FindProcess(pid); err == nil {
						_ = p.Kill()
					}
				}
			}
		})
		start := time.Now()
		_, err := kb.Get("gum.api_key.x")
		if !errors.Is(err, ErrKeychainTimeout) {
			t.Fatalf("got %v", err)
		}
		// Without the wait delay Run blocks for the grandchild's full 8 s; the
		// guard is below that and well above the 250 ms delay.
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("a killed call waited %s for a grandchild holding the pipe", d)
		}
	})
	heads := []string{"", "not-a-gum-head", "12", "gumkeys-v1-n0", "gumkeys-v1-n33", "gumkeys-v1-n999999", "gumkeys-v1-nx", "gumkeys-v1-n-1"}
	for _, head := range heads {
		t.Run(fmt.Sprintf("foreign head %q is refused after one get", head), func(t *testing.T) {
			s := newKeysStub(t)
			key := "gum.api_key.x"
			s.putStored(t, "app-a", keysName(key), head)
			_, err := testKeys("app-a").Get(key)
			var ae *AuthError
			if !errors.As(err, &ae) || ae.Code != "AUTH_KEYCHAIN_UNAVAILABLE" || !strings.Contains(ae.HumanRemediation, "not a gum entry") {
				t.Fatalf("got %v", err)
			}
			if lines := strings.Split(strings.TrimSpace(s.read(t, "argv.log")), "\n"); len(lines) != 1 {
				t.Fatalf("a refused head must cost one keys call, got %v", lines)
			}
		})
	}
}

func TestSelectKeyring(t *testing.T) {
	// kind is what BOTH selectors must return: "os", "keys" or "fail".
	cases := []struct {
		name, backend, app, kind string
		check                    func(t *testing.T, kb KeyringBackend)
	}{
		{"unset is the OS keyring", "", "", "os", nil},
		{"unset ignores a stray app id", "", "app-a", "os", nil},
		{"keys with app", "keys", "app-a", "keys", func(t *testing.T, kb KeyringBackend) {
			if k := kb.(*KeysKeyring); k.app != "app-a" {
				t.Fatalf("app %q", k.app)
			}
		}},
		{"keys without app is a named error", "keys", "", "fail", func(t *testing.T, kb KeyringBackend) {
			_, err := kb.Get("k")
			if err == nil || !strings.Contains(err.Error(), "GUM_KEYS_APP") {
				t.Fatalf("got %v", err)
			}
			if kb.Set("k", "v") == nil || kb.Delete("k") == nil {
				t.Fatal("set and delete must fail too")
			}
		}},
		{"other value is a named error, no OS fallback", "file", "app-a", "fail", func(t *testing.T, kb KeyringBackend) {
			_, err := kb.Get("k")
			if err == nil || !strings.Contains(err.Error(), `unknown GUM_KEYRING_BACKEND value "file"`) {
				t.Fatalf("got %v", err)
			}
		}},
		{"case matters", "KEYS", "app-a", "fail", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(KeyringBackendEnv, c.backend)
			t.Setenv(KeysAppEnv, c.app)
			wantMode := map[string]keyringMode{"NewKeyring": keyringInteractive, "NewBestEffortKeyring": keyringBestEffort}
			interactive, bestEffort := NewKeyring(), NewBestEffortKeyring()
			for label, kb := range map[string]KeyringBackend{"NewKeyring": interactive, "NewBestEffortKeyring": bestEffort} {
				switch c.kind {
				case "os":
					o, ok := kb.(*OSKeyring)
					if !ok {
						t.Fatalf("%s returned %T, want *OSKeyring", label, kb)
					}
					if want := wantMode[label]; o.mode != want {
						t.Fatalf("%s mode %v, want %v", label, o.mode, want)
					}
				case "keys":
					k, ok := kb.(*KeysKeyring)
					if !ok {
						t.Fatalf("%s returned %T, want *KeysKeyring", label, kb)
					}
					if want := wantMode[label]; k.mode != want {
						t.Fatalf("%s mode %v, want %v", label, k.mode, want)
					}
				case "fail":
					if _, ok := kb.(failedKeyring); !ok {
						t.Fatalf("%s returned %T, want the failing backend (never the OS keyring)", label, kb)
					}
				}
			}
			if c.check != nil {
				c.check(t, interactive)
			}
		})
	}
}

func TestDefaultConstructorsUseTheSelector(t *testing.T) {
	t.Setenv(KeyringBackendEnv, "keys")
	t.Setenv(KeysAppEnv, "app-a")
	if _, ok := NewDefaultCompositeResolver().Keyring.(*KeysKeyring); !ok {
		t.Error("NewDefaultCompositeResolver bypasses the selector")
	}
	if _, ok := NewAPIKeyResolver().Keyring.(*KeysKeyring); !ok {
		t.Error("NewAPIKeyResolver bypasses the selector")
	}
	if _, ok := NewDefaultCredentialVault().kb.(*KeysKeyring); !ok {
		t.Error("NewDefaultCredentialVault bypasses the selector")
	}
	if _, ok := (&CompositeResolver{}).keyring().(*KeysKeyring); !ok {
		t.Error("CompositeResolver.keyring() default bypasses the selector")
	}
}

func TestKeysBinEnv(t *testing.T) {
	setStub := func(t *testing.T) (*keysStub, string) {
		s := newKeysStub(t)
		return s, filepath.Join(s.dir, "bin", "keys")
	}
	t.Run("absolute path is the binary that runs, PATH is not used", func(t *testing.T) {
		s, bin := setStub(t)
		// a second stub that records its own use; the PATH stub is removed below.
		other := filepath.Join(t.TempDir(), "mykeys")
		body := strings.Replace(keysStubScript, "D=\"$KEYS_STUB_DIR\"", "D=\"$KEYS_STUB_DIR\"\necho used >> \"$D/bin-used.log\"", 1)
		if err := os.WriteFile(other, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Remove(bin) // the PATH stub is removed: only GUM_KEYS_BIN can be run
		t.Setenv(KeysBinEnv, other)
		if err := testKeys("app-a").Set("gum.k", "secretvalue123"); err != nil {
			t.Fatal(err)
		}
		if s.read(t, "bin-used.log") == "" {
			t.Fatal("GUM_KEYS_BIN binary was not the one run")
		}
		if got, _ := testKeys("app-a").Get("gum.k"); got != "secretvalue123" {
			t.Fatal("round trip failed")
		}
	})
	refused := map[string]func(t *testing.T, s *keysStub) string{
		"relative path to an existing executable": func(t *testing.T, s *keysStub) string {
			t.Chdir(s.dir)
			return "bin/keys"
		},
		"missing file": func(t *testing.T, s *keysStub) string { return filepath.Join(s.dir, "nope") },
		"directory":    func(t *testing.T, s *keysStub) string { return filepath.Join(s.dir, "bin") },
		"not executable": func(t *testing.T, s *keysStub) string {
			p := filepath.Join(s.dir, "plain")
			if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		},
	}
	for name, mk := range refused {
		t.Run(name+" is refused with no PATH fallback", func(t *testing.T) {
			s := newKeysStub(t) // a working keys is on PATH: it must not be used
			t.Setenv(KeysBinEnv, mk(t, s))
			_, err := testKeys("app-a").Get("gum.k")
			var ae *AuthError
			if !errors.As(err, &ae) || ae.Code != "AUTH_KEYCHAIN_UNAVAILABLE" || !strings.Contains(ae.Error()+ae.HumanRemediation, KeysBinEnv) {
				t.Fatalf("got %v", err)
			}
			if s.read(t, "argv.log") != "" {
				t.Fatal("keys on PATH was run despite a bad GUM_KEYS_BIN")
			}
		})
	}
	for _, mode := range []string{"unset", "empty string"} {
		t.Run(mode+" keeps the PATH lookup", func(t *testing.T) {
			s := newKeysStub(t)
			t.Setenv(KeysBinEnv, "")
			if mode == "unset" {
				os.Unsetenv(KeysBinEnv)
			}
			if err := testKeys("app-a").Set("gum.k", "secretvalue123"); err != nil {
				t.Fatal(err)
			}
			if s.read(t, "argv.log") == "" {
				t.Fatal("PATH keys not run")
			}
		})
	}
	t.Run("secret stays on stdin when GUM_KEYS_BIN is set", func(t *testing.T) {
		s, bin := setStub(t)
		t.Setenv(KeysBinEnv, bin)
		t.Setenv("KEYS_STUB_RECORD_ENV", "1")
		secret := "PLANTED" + randPrintable(40, 33)
		if err := testKeys("app-a").Set("gum.k", secret); err != nil {
			t.Fatal(err)
		}
		if r := secretLeakReport(s, t, secret); r != "" {
			t.Fatal(r)
		}
	})
}
