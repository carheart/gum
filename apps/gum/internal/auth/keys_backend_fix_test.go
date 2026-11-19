package auth

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func asKeychainErr(t *testing.T, err error) *AuthError {
	t.Helper()
	var ae *AuthError
	if !errors.As(err, &ae) || ae.Code != "AUTH_KEYCHAIN_UNAVAILABLE" {
		t.Fatalf("want an AUTH_KEYCHAIN_UNAVAILABLE AuthError, got %T %v", err, err)
	}
	return ae
}

const fixKey = "gum.byo_oauth.0123456789abcdef"

// F-4: the selector's error carries the code, so the CLI does not rewrite it
// to AUTH_REQUIRED with a login hint.
func TestSelectKeyringErrorsCarryTheKeychainCode(t *testing.T) {
	for _, c := range []struct{ backend, app, want string }{
		{"keys", "", "GUM_KEYS_APP"},
		{"bogus", "app-a", `unknown GUM_KEYRING_BACKEND value "bogus"`},
	} {
		t.Setenv(KeyringBackendEnv, c.backend)
		t.Setenv(KeysAppEnv, c.app)
		_, err := selectKeyring(keyringInteractive)
		ae := asKeychainErr(t, err)
		if !errors.Is(err, ErrKeyringMisconfigured) || !strings.Contains(ae.HumanRemediation, c.want) {
			t.Fatalf("%s: got %v", c.backend, err)
		}
		if got := ae.AsStructuredError(); got == nil || string(got.ErrCode) != "AUTH_KEYCHAIN_UNAVAILABLE" {
			t.Fatalf("%s: structured error %+v", c.backend, got)
		}
	}
}

// F-3: a fall-through to the env var must not hide a wrong backend setting.
func TestLookupDeveloperTokenSurfacesSelectorError(t *testing.T) {
	t.Setenv(EnvGoogleAdsDeveloperToken, "env-tok")
	t.Setenv(KeyringBackendEnv, "keys") // GUM_KEYS_APP forgotten
	got, err := LookupDeveloperToken(NewKeyring(), "default")
	if got != "" || !errors.Is(err, ErrKeyringMisconfigured) {
		t.Fatalf("got (%q, %v); want the selector error and no env fallback", got, err)
	}
	asKeychainErr(t, err)
}

func TestLookupDeveloperTokenStillFallsBackWhenTheKeychainIsDown(t *testing.T) {
	// Control for the test above: a failing keychain (not a bad setting) keeps
	// the documented env-var fallback.
	t.Setenv(EnvGoogleAdsDeveloperToken, "env-tok")
	got, err := LookupDeveloperToken(errKeyring{getErr: errors.New("locked")}, "default")
	if got != "env-tok" || err != nil {
		t.Fatalf("got (%q, %v); want env-tok", got, err)
	}
}

func TestAPIKeyResolverSurfacesSelectorError(t *testing.T) {
	t.Setenv(EnvAPIKeyVar, "env-key")
	t.Setenv(KeyringBackendEnv, "bogus")
	_, err := NewAPIKeyResolver().Resolve(t.Context(), nil)
	if !errors.Is(err, ErrKeyringMisconfigured) {
		t.Fatalf("got %v; want the selector error, not AUTH_API_KEY_MISSING or the env key", err)
	}
	// Control: with the setting fixed and the keychain down, the env key is used.
	r := &APIKeyResolver{Keyring: errKeyring{getErr: errors.New("locked")}}
	r.Lookup = r.defaultLookup
	creds, err := r.Resolve(t.Context(), nil)
	if err != nil || creds.APIKey != "env-key" {
		t.Fatalf("control: got (%v, %v)", creds, err)
	}
}

// F-2: the best-effort selector is held to the same setting and keeps its
// short bound even when the interactive bound is raised.
func TestKeysKeyringBestEffortUsesTheShortBound(t *testing.T) {
	newKeysStub(t)
	if err := testKeys("app-a").Set(fixKey, "secret-value-1"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(KeyringBackendEnv, "keys")
	t.Setenv(KeysAppEnv, "app-a")
	// The call blocks until killed. With the interactive bound raised to 60 s
	// it would block far past the hang guard unless the short cap applies.
	t.Setenv("KEYS_STUB_HANG", "30")
	t.Setenv(keyringTimeoutEnv, "60s")
	start := time.Now()
	_, err := NewBestEffortKeyring().Get(fixKey)
	if !errors.Is(err, ErrKeychainTimeout) {
		t.Fatalf("got %v; want the short-bound timeout", err)
	}
	if d := time.Since(start); d > hangGuard {
		t.Fatalf("best-effort call hung for %s", d)
	}
}

// keysCalls counts the stub calls of one verb (argv.log: "<verb> <id> ...").
func keysCalls(s *keysStub, t *testing.T, verb string) int {
	t.Helper()
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(s.read(t, "argv.log")), "\n") {
		if strings.HasPrefix(line, verb+" ") {
			n++
		}
	}
	return n
}

// F-5: one deadline covers every call of a Get, a Set and a Delete. Each stub
// call sleeps 0.4 s against a 1 s bound, so every single call fits the bound
// and a per-call timeout would never fire; the whole operation does not fit.
// Asserted: the timeout error and that the calls stopped early (counts, not
// elapsed time); the hang guard is the only wall-clock limit.
func TestKeysKeyringOneDeadlineAcrossChunkCalls(t *testing.T) {
	const chunks = 3
	value := randPrintable(chunks*keysChunkRaw, 31)
	cases := []struct {
		name, verb string
		prepare    bool // store the value first
		op         func(kb *KeysKeyring) error
		allCalls   int // calls of that verb if no deadline cut the operation short
	}{
		{"Get", "get", true, func(kb *KeysKeyring) error { _, err := kb.Get(fixKey); return err }, 1 + chunks},
		{"Set", "set", false, func(kb *KeysKeyring) error { return kb.Set(fixKey, value) }, chunks + 1},
		{"Delete", "remove", true, func(kb *KeysKeyring) error { return kb.Delete(fixKey) }, chunks + 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newKeysStub(t)
			kb := testKeys("app-a")
			if c.prepare {
				if err := kb.Set(fixKey, value); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Remove(filepath.Join(s.dir, "argv.log")); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			t.Setenv("KEYS_STUB_SLEEP", "0.4")
			t.Setenv(keyringTimeoutEnv, "1s")
			start := time.Now()
			err := c.op(kb)
			if !errors.Is(err, ErrKeychainTimeout) {
				t.Fatalf("got %v; want one shared deadline to expire", err)
			}
			if got := keysCalls(s, t, c.verb); got == 0 || got >= c.allCalls {
				t.Fatalf("%s calls = %d; want 1..%d (the deadline must cut the operation short)", c.verb, got, c.allCalls-1)
			}
			if d := time.Since(start); d > hangGuard {
				t.Fatalf("%s hung for %s", c.name, d)
			}
		})
	}
}

// F-10: failure arms of the chunk protocol.
func TestKeysKeyringChunkAndExitFailures(t *testing.T) {
	setup := func(t *testing.T) (*keysStub, *KeysKeyring) {
		s := newKeysStub(t)
		kb := testKeys("app-a")
		if err := kb.Set(fixKey, randPrintable(3*keysChunkRaw, 41)); err != nil {
			t.Fatal(err)
		}
		return s, kb
	}
	chunkFile := func(s *keysStub, i int) string {
		return filepath.Join(s.dir, "store", "app-a_"+chunkName(keysName(fixKey), i))
	}
	t.Run("a missing chunk is an incomplete entry", func(t *testing.T) {
		s, kb := setup(t)
		if err := os.Remove(chunkFile(s, 1)); err != nil {
			t.Fatal(err)
		}
		_, err := kb.Get(fixKey)
		if ae := asKeychainErr(t, err); !strings.Contains(ae.HumanRemediation, "incomplete") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a chunk without the gum prefix is an incomplete entry", func(t *testing.T) {
		s, kb := setup(t)
		s.putStored(t, "app-a", chunkName(keysName(fixKey), 2), "somebody-elses-value")
		_, err := kb.Get(fixKey)
		if ae := asKeychainErr(t, err); !strings.Contains(ae.HumanRemediation, "incomplete") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a corrupt base64 chunk is a corrupt entry", func(t *testing.T) {
		s, kb := setup(t)
		s.putStored(t, "app-a", chunkName(keysName(fixKey), 0), keysChunkPrefix+"!!!not base64!!!")
		_, err := kb.Get(fixKey)
		if ae := asKeychainErr(t, err); !strings.Contains(ae.HumanRemediation, "corrupt") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("remove exiting with a code other than 0 or 3 fails Delete", func(t *testing.T) {
		s, kb := setup(t)
		t.Setenv("KEYS_STUB_REMOVE_FAIL", "7")
		if ae := asKeychainErr(t, kb.Delete(fixKey)); !strings.Contains(ae.HumanRemediation, "exit 7") {
			t.Fatalf("got %v", ae)
		}
		if len(s.stored(t)) != 4 {
			t.Fatalf("nothing may be reported deleted: %v", s.stored(t))
		}
	})
	t.Run("a Set that fails part-way returns an error and keeps the old head", func(t *testing.T) {
		s := newKeysStub(t)
		kb := testKeys("app-a")
		if err := kb.Set(fixKey, "old-value-1"); err != nil {
			t.Fatal(err)
		}
		headBefore := s.read(t, "store/app-a_"+keysName(fixKey))
		t.Setenv("KEYS_STUB_SET_FAIL_ID", "app-a/"+chunkName(keysName(fixKey), 1))
		err := kb.Set(fixKey, randPrintable(3*keysChunkRaw, 42))
		asKeychainErr(t, err)
		if got := s.read(t, "store/app-a_"+keysName(fixKey)); got != headBefore {
			t.Fatalf("the head must not move on a failed Set: %q -> %q", headBefore, got)
		}
		for _, n := range s.stored(t) {
			if strings.HasSuffix(n, "-2") {
				t.Fatalf("chunk 2 was written after chunk 1 failed: %v", s.stored(t))
			}
		}
	})
}

// F-29 / F-10: an unreadable head means "assume every chunk may exist".
func TestKeysKeyringUnreadableHeadClearsLeftovers(t *testing.T) {
	t.Run("Set over a foreign head removes stray chunks", func(t *testing.T) {
		s := newKeysStub(t)
		s.putStored(t, "app-a", keysName(fixKey), "not-a-gum-head")
		s.putStored(t, "app-a", chunkName(keysName(fixKey), 5), keysChunkPrefix+"c3RyYXk")
		kb := testKeys("app-a")
		if err := kb.Set(fixKey, "fresh-value-1"); err != nil {
			t.Fatal(err)
		}
		if got, err := kb.Get(fixKey); err != nil || got != "fresh-value-1" {
			t.Fatalf("got (%q,%v)", got, err)
		}
		if n := len(s.stored(t)); n != 2 {
			t.Fatalf("chunk 0 + head only, got %v", s.stored(t))
		}
	})
	t.Run("Delete over a foreign head removes stray chunks and the head", func(t *testing.T) {
		s := newKeysStub(t)
		s.putStored(t, "app-a", keysName(fixKey), "not-a-gum-head")
		s.putStored(t, "app-a", chunkName(keysName(fixKey), 7), keysChunkPrefix+"c3RyYXk")
		if err := testKeys("app-a").Delete(fixKey); err != nil {
			t.Fatal(err)
		}
		if got := s.stored(t); len(got) != 0 {
			t.Fatalf("left over: %v", got)
		}
	})
}

// F-14: under the keys backend gum writes nothing under HOME. Control: a stub
// that does write there is seen by the same snapshot.
func homeSnapshot(t *testing.T, home string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func TestKeysBackendWritesNothingUnderHome(t *testing.T) {
	run := func(t *testing.T) (before, after []string) {
		newKeysStub(t)
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
		t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
		t.Setenv(KeyringBackendEnv, "keys")
		t.Setenv(KeysAppEnv, "app-a")
		before = homeSnapshot(t, home)
		kb := NewKeyring()
		if err := StoreAPIKey(kb, "default", "api-key-value-1"); err != nil {
			t.Fatal(err)
		}
		if got, err := LookupAPIKey(kb, "default"); err != nil || got != "api-key-value-1" {
			t.Fatalf("round trip: (%q,%v)", got, err)
		}
		if err := kb.Set(fixKey, randPrintable(2*keysChunkRaw, 51)); err != nil {
			t.Fatal(err)
		}
		if err := kb.Delete(fixKey); err != nil {
			t.Fatal(err)
		}
		return before, homeSnapshot(t, home)
	}
	t.Run("nothing is written", func(t *testing.T) {
		before, after := run(t)
		if strings.Join(before, "|") != strings.Join(after, "|") {
			t.Fatalf("HOME changed: %v -> %v", before, after)
		}
	})
	t.Run("control: a stub that writes under HOME is detected", func(t *testing.T) {
		t.Setenv("KEYS_STUB_LEAK_HOME", "1")
		before, after := run(t)
		if strings.Join(before, "|") == strings.Join(after, "|") {
			t.Fatal("snapshot did not see the planted write")
		}
	})
}

// F-15 control: the leak check must fail for a stub that echoes stdin to argv.
func TestSecretLeakCheckSeesALeakyStub(t *testing.T) {
	s := newKeysStub(t)
	t.Setenv("KEYS_STUB_RECORD_ENV", "1")
	t.Setenv("KEYS_STUB_LEAK_ARGV", "1")
	secret := "PLANTED" + randPrintable(40, 61)
	if err := testKeys("app-a").Set("gum.k", secret); err != nil {
		t.Fatal(err)
	}
	if r := secretLeakReport(s, t, secret); !strings.Contains(r, "argv.log") {
		t.Fatalf("leak not reported: %q", r)
	}
}

// A developer-shell guard: it fails only when the shell sets one of the
// ambient variables and TestMain's Unsetenv loop did not clear it.
func TestAmbientKeysEnvIsClearedForTheSuite(t *testing.T) {
	for _, k := range ambientKeysEnv {
		if v, ok := os.LookupEnv(k); ok {
			t.Errorf("%s=%q leaked into the test process", k, v)
		}
	}
}
