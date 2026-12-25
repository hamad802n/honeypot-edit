package update

import (
	"context"
	"errors"
	"os"
	"testing"
)

// The update code is kept and tested as it is; only a built Decoyline has
// updates switched off (Disabled). TestMain switches them on for this
// package's own tests, which point the site at stand-in servers.
func TestMain(m *testing.M) {
	Disabled = false
	os.Exit(m.Run())
}

// No release key is built in: upstream's keys were removed, so nothing signed
// for the original project verifies here. (When Decoyline gets keys of its
// own, replace this with a check that each one is a well-formed ed25519 key.)
func TestNoUpstreamReleaseKeys(t *testing.T) {
	if n := len(TrustedKeys()); n != 0 {
		t.Fatalf("TrustedKeys() = %d keys, want none until Decoyline has its own", n)
	}
}

// A built Decoyline never fetches anything and never counts as updatable.
func TestDisabledFetchesNothing(t *testing.T) {
	Disabled = true
	t.Cleanup(func() { Disabled = false })
	if Updatable("v1.2.3") {
		t.Fatal("a release build counts as updatable while updates are switched off")
	}
	if _, err := get(context.Background(), "https://"+Host+"/stable/latest.json", maxSmall); !errors.Is(err, ErrDisabled) {
		t.Fatalf("get with updates switched off = %v, want ErrDisabled", err)
	}
}
