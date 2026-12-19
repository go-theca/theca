package fido2

import (
	"context"
	"errors"
	"strings"
	"testing"

	authn "github.com/go-authn/fido"

	"github.com/go-theca/theca"
)

// noPINKey is a fake key on which any PIN call is counted: with WithUVOnly
// none may happen, whatever the fingerprint answers.
type noPINKey struct {
	*fakeKey
	pinCalls int
}

func (k *noPINKey) PINRetries(ctx context.Context) (authn.Retries, error) {
	k.pinCalls++
	return k.fakeKey.PINRetries(ctx)
}

func (k *noPINKey) PINTokenBytes(ctx context.Context, p []byte, pr authn.PINProtocol, perm authn.Permissions, rp string) (authn.Token, error) {
	k.pinCalls++
	return k.fakeKey.PINTokenBytes(ctx, p, pr, perm, rp)
}

func withNoPIN(t *testing.T, f *fakeKey) *noPINKey {
	t.Helper()
	k := &noPINKey{fakeKey: f}
	saved := openKey
	t.Cleanup(func() { openKey = saved })
	openKey = func(_ context.Context, c *config) (key, string, error) {
		lastConfig = *c
		return k, "fake key", nil
	}
	return k
}

func TestUVOnlyNeverReachesThePIN(t *testing.T) {
	invalid, blocked, notAllowed := statusErr(statusUVInvalid), statusErr(statusUVBlocked), statusErr(statusNotAllowed)
	cases := map[string]struct {
		seq    []error
		reason string
	}{
		"blocked":          {[]error{blocked}, "the fingerprint is blocked"},
		"not enrolled":     {[]error{notAllowed}, "no fingerprint is enrolled"},
		"not recognised":   {[]error{invalid}, "the fingerprint was not recognised"},
		"retries then out": {[]error{invalid, invalid, invalid, invalid, invalid}, "the fingerprint was not recognised"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake(true)
			f.uvSeq, f.uvRetries = c.seq, 9
			if name == "not recognised" {
				f.uvRetries = 0 // none left: the first answer is final
			}
			k := withNoPIN(t, f)
			pinAsked := 0
			d, err := Open(ctx, func() ([]byte, error) { pinAsked++; return []byte("1234"), nil }, WithUVOnly())
			if err != nil {
				t.Fatal(err)
			}
			if !lastConfig.uvOnly {
				t.Fatal("the option did not reach the key opener")
			}
			for opName, op := range map[string]func() error{
				"enroll": func() error { _, err := d.Enroll(ctx, salts(1)); return err },
				"derive": func() error { _, err := d.Derive(ctx, salts(1)); return err },
			} {
				f.uvSeq = append([]error(nil), c.seq...)
				err := op()
				if !errors.Is(err, ErrUVLocked) || !strings.Contains(err.Error(), c.reason) ||
					!strings.Contains(err.Error(), "the PIN is refused (uv-only)") {
					t.Errorf("%s: %v", opName, err)
				}
			}
			if k.pinCalls != 0 || pinAsked != 0 || f.pinSeen != "" {
				t.Errorf("the PIN was used: keyCalls=%d asked=%d seen=%q", k.pinCalls, pinAsked, f.pinSeen)
			}
		})
	}
}

func TestUVOnlyWorksWithAFingerprint(t *testing.T) {
	f := newFake(true)
	k := withNoPIN(t, f)
	d, err := Open(ctx, nil, WithUVOnly())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Enroll(ctx, salts(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Derive(ctx, salts(1)); err != nil {
		t.Fatal(err)
	}
	if k.pinCalls != 0 || f.uvCalls != 3 {
		t.Errorf("pinCalls=%d uvCalls=%d (want 0 and 3: two for the enrolment, one to derive)", k.pinCalls, f.uvCalls)
	}
}

func TestUVOnlyRefusesAKeyWithoutAFingerprintAtOpen(t *testing.T) {
	f := newFake(false) // a PIN is set, no fingerprint enrolled
	withFake(t, f, nil)
	if _, err := Open(ctx, pinFn("1234")); err != nil {
		t.Fatalf("control: without the option the PIN key opens: %v", err)
	}
	f.closed = false
	_, err := Open(ctx, pinFn("1234"), WithUVOnly())
	if !errors.Is(err, ErrUnsuitable) || !strings.Contains(err.Error(), "no fingerprint enrolled; the PIN is refused (uv-only)") {
		t.Fatalf("%v", err)
	}
	if !f.closed {
		t.Error("the refused key was not closed")
	}
}

func TestUVOnlyIsRefusedOnWindowsUnlessElevated(t *testing.T) {
	sg, sw, se := goos, winAPI, winElevated
	t.Cleanup(func() { goos, winAPI, winElevated = sg, sw, se })
	goos, winAPI, winElevated = "windows", goodWin(), func() bool { return false }
	if w, err := Open(ctx, nil); err != nil || w == nil {
		t.Fatalf("control: Windows opens without the option: %v", err)
	}
	_, err := Open(ctx, nil, WithUVOnly())
	if !errors.Is(err, ErrUnsuitable) || !strings.Contains(err.Error(), "as administrator") ||
		!strings.Contains(err.Error(), "the PIN is refused (uv-only)") {
		t.Fatalf("%v", err)
	}
}

// Elevated on Windows, --uv-only speaks CTAP over raw HID like macOS and
// Linux: the key is opened through openKey, never webauthn.dll, and a key
// without a fingerprint is refused.
func TestUVOnlyOnElevatedWindowsSpeaksCTAP(t *testing.T) {
	sg, sw, se := goos, winAPI, winElevated
	t.Cleanup(func() { goos, winAPI, winElevated = sg, sw, se })
	goos, winAPI, winElevated = "windows", goodWin(), func() bool { return true }
	f := newFake(true)
	withFake(t, f, nil)
	d, err := Open(ctx, nil, WithUVOnly())
	if err != nil || d.win != nil || d.k == nil {
		t.Fatalf("%+v %v", d, err)
	}
	f2 := newFake(false)
	withFake(t, f2, nil)
	if _, err := Open(ctx, pinFn("1234"), WithUVOnly()); !errors.Is(err, ErrUnsuitable) || !strings.Contains(err.Error(), "no fingerprint enrolled") {
		t.Fatalf("%v", err)
	}
}

// Without the option a failed fingerprint still falls back to the PIN (#42):
// the option, not the code path, is what refuses it.
func TestWithoutUVOnlyTheFallbackRemains(t *testing.T) {
	f := newFake(true)
	f.uvSeq = []error{statusErr(statusUVBlocked)}
	withFake(t, f, nil)
	d, err := Open(ctx, pinFn("1234"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Derive(ctx, salts(1)); !errors.Is(err, theca.ErrNoCredential) || f.pinSeen != "1234" {
		t.Fatalf("%v pin=%q", err, f.pinSeen)
	}
}
