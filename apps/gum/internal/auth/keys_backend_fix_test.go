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
	got, err := LookupDeveloperToken(failingKeyring{}, "default")
	if got != "env-tok" || err != nil {
		t.Fatalf("got (%q, %v); want env-tok", got, err)
	}
}

type failingKeyring struct{}

func (failingKeyring) Get(string) (string, error) { return "", errors.New("locked") }
func (failingKeyring) Set(string, string) error   { return errors.New("locked") }
func (failingKeyring) Delete(string) error        { return errors.New("locked") }

func TestAPIKeyResolverSurfacesSelectorError(t *testing.T) {
	t.Setenv(EnvAPIKeyVar, "env-key")
	t.Setenv(KeyringBackendEnv, "bogus")
	_, err := NewAPIKeyResolver().Resolve(t.Context(), nil)
	if !errors.Is(err, ErrKeyringMisconfigured) {
		t.Fatalf("got %v; want the selector error, not AUTH_API_KEY_MISSING or the env key", err)
	}
	// Control: with the setting fixed and the keychain down, the env key is used.
	r := &APIKeyResolver{Keyring: failingKeyring{}}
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
	t.Setenv("KEYS_STUB_SLEEP", "3")
	t.Setenv(keyringTimeoutEnv, "60s")
	start := time.Now()
	_, err := NewBestEffortKeyring().Get(fixKey)
	if !errors.Is(err, ErrKeychainTimeout) {
		t.Fatalf("got %v; want the short-bound timeout", err)
	}
	if d := time.Since(start); d > 2800*time.Millisecond {
		t.Fatalf("best-effort call took %s; the cap is %s", d, bestEffortKeyringTimeout)
	}
}

// F-5: one deadline covers every chunk call of a Get.
func TestKeysKeyringOneDeadlineAcrossChunkCalls(t *testing.T) {
	newKeysStub(t)
	kb := testKeys("app-a")
	if err := kb.Set(fixKey, randPrintable(3*keysChunkRaw, 31)); err != nil {
		t.Fatal(err)
	}
	// Head + 3 chunks = 4 calls of 0.4 s each: every call fits the 1 s bound,
	// the whole Get (1.6 s) does not.
	t.Setenv("KEYS_STUB_SLEEP", "0.4")
	t.Setenv(keyringTimeoutEnv, "1s")
	start := time.Now()
	_, err := kb.Get(fixKey)
	if !errors.Is(err, ErrKeychainTimeout) {
		t.Fatalf("got %v; want one shared deadline to expire", err)
	}
	if d := time.Since(start); d > 1400*time.Millisecond {
		t.Fatalf("Get took %s; one 1 s deadline must cover all chunk calls", d)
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

func TestAmbientKeysEnvIsClearedForTheSuite(t *testing.T) {
	for _, k := range []string{KeyringBackendEnv, KeysAppEnv, KeysBinEnv} {
		if v, ok := os.LookupEnv(k); ok {
			t.Errorf("%s=%q leaked into the test process", k, v)
		}
	}
}
