package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/secretsource"
)

// TestLiveCredentialsToKeychain serves a real container on loopback with
// --credentials-to keychain:..., reads the entry back from the real macOS
// Keychain while it is served, stops serve, and checks the entry is gone.
// THECA_LIVE_CREDSTO names a durable directory for the container (never a
// temporary one); unset, the test is skipped:
//
//	THECA_LIVE_CREDSTO=$HOME/Documents/VCS/GIT/localhost/go-theca-theca-credsto-live \
//	  go test ./cmd/theca -run TestLiveCredentialsToKeychain -v -count=1
func TestLiveCredentialsToKeychain(t *testing.T) {
	dir := os.Getenv("THECA_LIVE_CREDSTO")
	if dir == "" {
		t.Skip("THECA_LIVE_CREDSTO names a durable directory for the live container; not set")
	}
	noSignals(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pw := secretFile(t, dir, "pw", "correct horse", 0o600)
	path := filepath.Join(dir, "live-"+time.Now().Format("20060102-150405")+".theca")
	if r := run(nil, "create", path, "--size", "4M", "--fs", "exfat", "--password-file", pw); r.e != nil {
		t.Fatalf("create: %v %s", r.e, r.err)
	}
	ref := "keychain:theca-live-test/serve-" + time.Now().Format("150405")
	t.Cleanup(func() { secretsource.Delete(context.Background(), ref) })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan result, 1)
	go func() {
		done <- runCtx(ctx, "serve", path, "--password-file", pw, "--credentials-to", ref, "--sync", "10ms")
	}()
	var cr credentials
	deadline := time.Now().Add(20 * time.Second)
	for {
		s, err := secretsource.Open(context.Background(), ref)
		if err == nil {
			err = json.Unmarshal(s.Bytes(), &cr)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if !errors.Is(err, secretsource.ErrNotFound) || time.Now().After(deadline) {
			t.Fatalf("entry never appeared: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.HasPrefix(cr.URL, "smb://127.0.0.1:") || !strings.HasPrefix(cr.User, "theca-") || len(cr.Password) < 30 {
		t.Fatalf("entry holds %+v", cr)
	}
	conn, err := net.DialTimeout("tcp", strings.TrimSuffix(strings.TrimPrefix(cr.URL, "smb://"), "/theca"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	t.Logf("entry %s read back from the Keychain: url=%s user=%s password=%d bytes", ref, cr.URL, cr.User, len(cr.Password))

	cancel()
	r := <-done
	if r.e != nil {
		t.Fatalf("serve: %v %q", r.e, r.err)
	}
	if _, err := secretsource.Open(context.Background(), ref); !errors.Is(err, secretsource.ErrNotFound) {
		t.Fatalf("entry after stop: %v", err)
	}
	t.Log("entry gone after stop")
	if r := run(nil, "verify", path, "--password-file", pw); r.e != nil {
		t.Fatalf("verify: %v", r.e)
	}
}
