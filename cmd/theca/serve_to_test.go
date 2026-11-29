package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-authn/secretsource"
	"github.com/go-theca/theca"
	"github.com/go-theca/theca/share"
)

// deleter replaces the secret manager's delete side; err is what it returns.
// order records "store" and "delete" as they happen, with the share's state.
func deleter(t *testing.T, err error) *[]string {
	t.Helper()
	var refs []string
	old := deleteSecret
	t.Cleanup(func() { deleteSecret = old })
	deleteSecret = func(_ context.Context, ref string) error {
		refs = append(refs, ref)
		return err
	}
	return &refs
}

func TestServeCredentialsToStoresAndDeletes(t *testing.T) {
	noSignals(t)
	_, path, pw := exfatContainer(t)
	calls := vault(t)
	var stoppedAtDelete bool
	fs := &fakeShare{done: make(chan struct{})}
	close(fs.done)
	withFakeShare(t, fs, nil)
	old := deleteSecret
	t.Cleanup(func() { deleteSecret = old })
	var deleted []string
	deleteSecret = func(_ context.Context, ref string) error {
		stoppedAtDelete = fs.stopped
		deleted = append(deleted, ref)
		return nil
	}
	r := runCtx(context.Background(), "serve", path, "--password-file", pw, "--credentials-to", "keychain:theca/serve")
	if r.e != nil {
		t.Fatalf("serve --credentials-to: %v %q", r.e, r.err)
	}
	if len(*calls) != 1 {
		t.Fatalf("store called %d times", len(*calls))
	}
	got := (*calls)[0]
	if got.ref != "keychain:theca/serve" || got.o != (secretsource.StoreOptions{}) {
		t.Fatalf("stored %q %+v", got.ref, got.o)
	}
	var cr credentials
	if err := json.Unmarshal([]byte(got.secret), &cr); err != nil {
		t.Fatal(err)
	}
	if cr != (credentials{URL: "smb://127.0.0.1:1/theca", User: "theca", Password: "secret"}) {
		t.Fatalf("stored credentials %+v", cr)
	}
	for _, b := range got.raw {
		if b != 0 {
			t.Fatal("the stored buffer was not wiped")
		}
	}
	if len(deleted) != 1 || deleted[0] != "keychain:theca/serve" || !stoppedAtDelete {
		t.Fatalf("deleted %v (share stopped first: %v)", deleted, stoppedAtDelete)
	}
	if !strings.Contains(r.out, "(credentials in keychain:theca/serve)") || strings.Contains(r.out+r.err, "secret\n") || strings.Contains(r.out+r.err, `"password"`) {
		t.Fatalf("output %q %q", r.out, r.err)
	}
}

func TestServeCredentialsToFailures(t *testing.T) {
	noSignals(t)
	_, path, pw := exfatContainer(t)
	args := []string{"serve", path, "--password-file", pw, "--credentials-to", "keychain:theca/serve"}

	// A store that fails stops the share and removes whatever it half-wrote.
	vault(t, "keychain:theca/serve")
	refs := deleter(t, nil)
	fs := &fakeShare{done: make(chan struct{})}
	close(fs.done) // were the failure ignored, serve would return instead of waiting forever
	withFakeShare(t, fs, nil)
	r := runCtx(context.Background(), args...)
	if r.e == nil || !strings.Contains(r.e.Error(), "manager locked") || !fs.stopped {
		t.Fatalf("store failure: %v stopped=%v", r.e, fs.stopped)
	}
	if len(*refs) != 1 {
		t.Fatalf("a failed store was not cleaned up: %v", *refs)
	}

	// ... and a failing cleanup is reported with it.
	refs = deleter(t, errors.New("keychain denied"))
	fs = &fakeShare{done: make(chan struct{})}
	close(fs.done)
	withFakeShare(t, fs, nil)
	r = runCtx(context.Background(), args...)
	if r.e == nil || !strings.Contains(r.e.Error(), "manager locked") || !strings.Contains(r.e.Error(), "keychain denied") {
		t.Fatalf("cleanup failure: %v", r.e)
	}

	// An entry that was already there is not ours: never deleted.
	old := storeSecret
	t.Cleanup(func() { storeSecret = old })
	storeSecret = func(context.Context, string, []byte, secretsource.StoreOptions) error {
		return fmt.Errorf("%w: keychain:theca/serve", secretsource.ErrExists)
	}
	refs = deleter(t, nil)
	fs = &fakeShare{done: make(chan struct{})}
	close(fs.done)
	withFakeShare(t, fs, nil)
	r = runCtx(context.Background(), args...)
	if !errors.Is(r.e, secretsource.ErrExists) || !strings.Contains(r.e.Error(), "delete it, or give another reference") || !fs.stopped || len(*refs) != 0 {
		t.Fatalf("existing entry: %v stopped=%v deleted=%v", r.e, fs.stopped, *refs)
	}

	// A share that fails to start stores nothing and deletes nothing.
	calls := vault(t)
	refs = deleter(t, nil)
	boom := errors.New("boom")
	withFakeShare(t, nil, boom)
	r = runCtx(context.Background(), args...)
	if !errors.Is(r.e, boom) || len(*calls) != 0 || len(*refs) != 0 {
		t.Fatalf("start failure: %v stored=%d deleted=%v", r.e, len(*calls), *refs)
	}
}

func TestServeCredentialsToDeleteAtStop(t *testing.T) {
	noSignals(t)
	_, path, pw := exfatContainer(t)
	vault(t)
	args := []string{"serve", path, "--password-file", pw, "--credentials-to", "keychain:theca/serve"}
	run1 := func(derr error) result {
		fs := &fakeShare{done: make(chan struct{})}
		close(fs.done)
		withFakeShare(t, fs, nil)
		deleter(t, derr)
		return runCtx(context.Background(), args...)
	}
	// An entry the user already removed is not an error.
	if r := run1(secretsource.ErrNotFound); r.e != nil {
		t.Fatalf("entry already gone: %v", r.e)
	}
	// Any other failure is: the password would outlive the share.
	if r := run1(errors.New("keychain denied")); r.e == nil || !strings.Contains(r.e.Error(), "keychain denied") {
		t.Fatalf("delete failure: %v", r.e)
	}
}

func TestServeCredentialsToRefusals(t *testing.T) {
	noSignals(t)
	_, path, pw := exfatContainer(t)
	calls := vault(t)
	started := false
	saved := startShare
	t.Cleanup(func() { startShare = saved })
	startShare = func(context.Context, *theca.Container, share.Options) (sharer, error) {
		started = true
		return nil, errors.New("must not start")
	}
	for name, ref := range map[string]string{
		"file":          "file:/tmp/x",
		"keepassxc":     "keepassxc:https://theca.example",
		"systemd-creds": "systemd-creds:theca",
		"attributes":    "secretservice:app=theca",
		"not a ref":     "nonsense",
	} {
		r := runCtx(context.Background(), "serve", path, "--password-file", pw, "--credentials-to", ref)
		if r.e == nil || !strings.Contains(r.e.Error(), "--credentials-to") {
			t.Errorf("%s: %v", name, r.e)
		}
		// An unparsable reference is refused by Parse, not by the scheme list.
		if name == "not a ref" && r.e != nil && strings.Contains(r.e.Error(), "cannot be used") {
			t.Errorf("%s: refused by the scheme list: %v", name, r.e)
		}
	}
	if started || len(*calls) != 0 {
		t.Fatal("a refused reference started a share or stored something")
	}
	// Both flags at once, and neither flag nor --mount.
	r := runCtx(context.Background(), "serve", path, "--password-file", pw, "--credentials-to", "keychain:a/b", "--credentials-out", "x")
	if r.e == nil || !strings.Contains(r.e.Error(), "none of the others can be") {
		t.Fatalf("both flags: %v", r.e)
	}
	r = runCtx(context.Background(), "serve", path, "--password-file", pw)
	if r.e == nil || !strings.Contains(r.e.Error(), "--credentials-to") || strings.Contains(r.e.Error(), "--credentials-out") {
		t.Fatalf("no way to reach the share: %v", r.e)
	}
}

func TestCredentialsOutIsDeprecated(t *testing.T) {
	noSignals(t)
	dir, path, pw := exfatContainer(t)
	fs := &fakeShare{done: make(chan struct{})}
	close(fs.done)
	withFakeShare(t, fs, nil)
	r := runCtx(context.Background(), "serve", path, "--password-file", pw, "--credentials-out", dir+"/c.json")
	want := "Flag --credentials-out is deprecated: it writes the password in plaintext to a file; use --credentials-to with keychain:SERVICE/ACCOUNT or secretservice:SERVICE/ACCOUNT\n"
	if r.e != nil || !strings.Contains(r.err, want) || strings.Contains(r.out, "deprecated") {
		t.Fatalf("deprecation: %v %q %q", r.e, r.err, r.out)
	}
	// Hidden from the help; --credentials-to is shown.
	h := runCtx(context.Background(), "serve", "--help")
	if strings.Contains(h.out, "--credentials-out") || !strings.Contains(h.out, "--credentials-to") {
		t.Fatalf("help %q", h.out)
	}
	// Without the flag, no warning.
	vault(t)
	deleter(t, nil)
	fs = &fakeShare{done: make(chan struct{})}
	close(fs.done)
	withFakeShare(t, fs, nil)
	r = runCtx(context.Background(), "serve", path, "--password-file", pw, "--credentials-to", "keychain:a/b")
	if strings.Contains(r.err, "deprecated: it writes") {
		t.Fatalf("warned without the flag: %q", r.err)
	}
}

func TestServeNetworkWarningNamesWhereThePasswordIs(t *testing.T) {
	noSignals(t)
	dir, path, pw := exfatContainer(t)
	vault(t)
	deleter(t, nil)
	for want, extra := range map[string][]string{
		"it is in the secret store entry keychain:a/b": {"--credentials-to", "keychain:a/b"},
		"it is in --credentials-out":                   {"--credentials-out", dir + "/n.json"},
		"it was handed to the file manager":            {"--mount"},
	} {
		fs := &fakeShare{done: make(chan struct{})}
		close(fs.done)
		withFakeShare(t, fs, nil)
		args := append([]string{"serve", path, "--password-file", pw, "--network", "--addr", "0.0.0.0:4455"}, extra...)
		r := runCtx(context.Background(), args...)
		if r.e != nil || !strings.Contains(r.err, "(every client must sign and encrypt); "+want+"\n") {
			t.Errorf("%s: %v %q", want, r.e, r.err)
		}
	}
}

func TestCredentialsJSON(t *testing.T) {
	for _, pw := range []string{"plain", `q"uo\te`, "ctl\x01\x1f\n\t", "é€😀", ""} {
		b := credentialsJSON(credentials{URL: `smb://h/s"`, User: "u"}, []byte(pw))
		var cr credentials
		if err := json.Unmarshal(b, &cr); err != nil {
			t.Fatalf("%q: %v in %s", pw, err, b)
		}
		if cr != (credentials{URL: `smb://h/s"`, User: "u", Password: pw}) {
			t.Errorf("%q: %+v", pw, cr)
		}
	}
}
