package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	keyringlib "github.com/zalando/go-keyring"

	"github.com/ehmo/gum/internal/adapters/googleads"
	"github.com/ehmo/gum/internal/auth"
)

// ambientKeysEnv are the settings that route auth.NewKeyring() to the real
// Keys CLI (see TestMain).
var ambientKeysEnv = []string{auth.KeyringBackendEnv, auth.KeysAppEnv, auth.KeysBinEnv}

func TestAmbientKeysEnvIsClearedForTheSuite(t *testing.T) {
	for _, k := range ambientKeysEnv {
		if v, ok := os.LookupEnv(k); ok {
			t.Errorf("%s=%q leaked into the test process", k, v)
		}
	}
}

// useKeysStubBackend selects the Keys backend with a stateful stub launcher
// (same contract as the keys stub in internal/auth/keys_backend_test.go, which
// is the fuller oracle; this one only feeds message lines). It touches
// set.marker in the returned dir on every `set`, so a test can prove the
// secret really went through keys.
func useKeysStubBackend(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
D=$(dirname "$0")
f="$D/store_$(printf %s "$2" | tr / _)"
case "$1" in
get) [ -f "$f" ] || exit 3; cat "$f" ;;
set) [ -n "$KEYS_STUB_FAIL_SET" ] && exit 1; cat > "$f"; echo set >> "$D/set.marker" ;;
remove) [ -f "$f" ] || exit 3; rm "$f" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "keys"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(auth.KeyringBackendEnv, "keys")
	t.Setenv(auth.KeysAppEnv, "app-a")
	t.Setenv(auth.KeysBinEnv, filepath.Join(dir, "keys"))
	return dir
}

func TestStoreLabelNamesTheSelectedBackend(t *testing.T) {
	keyringlib.MockInit()
	t.Cleanup(keyringlib.MockInit)
	t.Setenv(auth.KeyringBackendEnv, "")
	if got := auth.StoreLabel(auth.NewKeyring()); got != "OS keychain" {
		t.Errorf("os: %q", got)
	}
	useKeysStubBackend(t)
	if got := auth.StoreLabel(auth.NewKeyring()); got != "the AI Wiki Keys store" {
		t.Errorf("keys: %q", got)
	}
	t.Setenv(auth.KeysAppEnv, "")
	if got := auth.StoreLabel(auth.NewKeyring()); got != "the configured keyring" {
		t.Errorf("misconfigured: %q", got)
	}
}

// F-6: use-api-key and use-ads-developer-token name the store that was used.
func TestAuthUseSecretVerbsNameTheSelectedStore(t *testing.T) {
	verbs := map[string]func() *cobra.Command{
		"use-api-key":             newAuthUseAPIKeyCmd,
		"use-ads-developer-token": newAuthUseAdsDeveloperTokenCmd,
	}
	for name, mk := range verbs {
		run := func(t *testing.T) (string, error) {
			cmd := mk()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetIn(strings.NewReader("secret-value-123\n"))
			cmd.SetArgs([]string{"--stdin"})
			err := cmd.Execute()
			return out.String(), err
		}
		t.Run(name+" success under keys", func(t *testing.T) {
			keyringlib.MockInit()
			t.Cleanup(keyringlib.MockInit)
			dir := useKeysStubBackend(t)
			out, err := run(t)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "OS keychain") || !strings.Contains(out, "stored in the AI Wiki Keys store under profile") {
				t.Errorf("got %q", out)
			}
			if _, serr := os.Stat(filepath.Join(dir, "set.marker")); serr != nil {
				t.Errorf("keys set did not run: %v", serr)
			}
		})
		t.Run(name+" failure under keys", func(t *testing.T) {
			keyringlib.MockInitWithError(errors.New("os keychain must not be reached"))
			t.Cleanup(keyringlib.MockInit)
			useKeysStubBackend(t)
			t.Setenv("KEYS_STUB_FAIL_SET", "1")
			_, err := run(t)
			if err == nil || strings.Contains(err.Error(), "OS keychain") || !strings.Contains(err.Error(), "store in the AI Wiki Keys store") {
				t.Errorf("got %v", err)
			}
		})
	}
}

type labeledBlockingKeyring struct{ blockingDoctorKeyring }

func (labeledBlockingKeyring) StoreLabel() string { return "the AI Wiki Keys store" }

func TestDoctorAuthNamesTheSelectedStore(t *testing.T) {
	t.Run("API key present", func(t *testing.T) {
		useKeysStubBackend(t)
		kb := auth.NewKeyring()
		if err := auth.StoreAPIKey(kb, "default", "api-key-value-1"); err != nil {
			t.Fatal(err)
		}
		got, done := doctorAuthFromKeyring(context.Background(), kb, "default")
		if !done || !got.OK || !strings.Contains(got.Summary, "API key present in the AI Wiki Keys store") {
			t.Errorf("got %+v done=%v", got, done)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		old := doctorKeyringTimeout
		doctorKeyringTimeout = 10 * time.Millisecond
		t.Cleanup(func() { close(release); doctorKeyringTimeout = old })
		got, _ := doctorAuthFromKeyring(context.Background(), labeledBlockingKeyring{blockingDoctorKeyring{release: release}}, "default")
		if got.Summary != "the AI Wiki Keys store lookup timed out" || strings.Contains(got.Hint, "OS keychain") {
			t.Errorf("got %+v", got)
		}
	})
}

// F-3 at the call site: the Google Ads adapter built by defaultAdapters
// returns the selector's named error for a wrong backend setting, where it
// used to report a missing developer token.
func TestDefaultAdaptersGoogleAdsSurfacesSelectorError(t *testing.T) {
	isolatedHome(t)
	// The control arm below reads the OS keychain path: a mock stands in.
	keyringlib.MockInit()
	t.Cleanup(keyringlib.MockInit)
	t.Setenv(auth.EnvGoogleAdsDeveloperToken, "env-tok")
	t.Setenv(auth.KeyringBackendEnv, "keys") // GUM_KEYS_APP forgotten
	adapterMap, _ := defaultAdapters("work")
	gads, ok := adapterMap["googleads.search"].(*googleads.Adapter)
	if !ok {
		t.Fatalf("adapter type %T", adapterMap["googleads.search"])
	}
	if _, err := gads.DevToken(); !errors.Is(err, auth.ErrKeyringMisconfigured) {
		t.Fatalf("DevToken err = %v; want the selector error", err)
	}
	// Control: with the setting fixed the env token is returned.
	t.Setenv(auth.KeyringBackendEnv, "")
	if tok, err := gads.DevToken(); err != nil || tok != "env-tok" {
		t.Fatalf("control: (%q, %v)", tok, err)
	}
}
