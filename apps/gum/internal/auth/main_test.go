package auth

import (
	"os"
	"testing"
)

// ambientKeysEnv are the settings that route NewKeyring() to the real Keys
// CLI. A developer shell for this fork has them set; the suite must not read
// or write real secrets through them.
var ambientKeysEnv = []string{KeyringBackendEnv, KeysAppEnv, KeysBinEnv}

func TestMain(m *testing.M) {
	for _, k := range ambientKeysEnv {
		os.Unsetenv(k)
	}
	os.Exit(m.Run())
}
