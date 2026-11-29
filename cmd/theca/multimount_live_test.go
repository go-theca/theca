package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestLiveSeveralContainersMountedAtOnce opens three real containers at the
// same time, through the real binary, the real secret manager and the real
// file-manager mount, and checks what a person would check: three different
// mount points, each write in its own container, `status` listing three,
// closing one leaving the other two, a second open of the same profile refused,
// and `verify` clean after everything.
//
// It needs a desktop (a keychain, a file manager mount), so it runs only when
// THECA_LIVE_MULTIMOUNT names a durable directory for the containers (never a
// temporary one: a container is data), and keychain: is the macOS form of the
// secret reference. Linux and Windows are not measured by this test.
//
//	THECA_LIVE_MULTIMOUNT=$HOME/Documents/VCS/GIT/localhost/go-theca-theca-multimount-testdata \
//	    go test ./cmd/theca -run TestLiveSeveralContainersMountedAtOnce -v -count=1
func TestLiveSeveralContainersMountedAtOnce(t *testing.T) {
	dir := os.Getenv("THECA_LIVE_MULTIMOUNT")
	if dir == "" {
		t.Skip("THECA_LIVE_MULTIMOUNT names the directory of the live containers; not set")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the live reference uses keychain:, macOS only; Linux and Windows are not measured")
	}
	bin := filepath.Join(dir, "theca-live")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	run := func(args ...string) (string, error) {
		var buf bytes.Buffer
		c := exec.Command(bin, args...)
		c.Stdout, c.Stderr = &buf, &buf
		err := c.Run()
		return buf.String(), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatalf("theca %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}

	names := []string{"mt-a", "mt-b", "mt-c"}
	file := func(n string) string { return filepath.Join(dir, n+".theca") }
	ref := func(n string) string { return "keychain:theca-multimount-test/" + n }
	for _, n := range names {
		os.Remove(file(n)) // exact name, a leftover of an earlier run
		must("create", "--fs", "exfat", "--size", "16M", "--generate", "24",
			"--password-to", ref(n), "--replace", "--recovery-to", ref(n+"-recovery"), file(n))
		must("profile", "add", "--replace", n, file(n), "--password-from", ref(n))
	}
	t.Cleanup(func() {
		for _, n := range names {
			run("close", n)
			run("profile", "remove", n)
		}
	})

	mountRE := regexp.MustCompile(`is open, mounted at (\S+)`)
	openAll := func() map[string]string {
		t.Helper()
		mounts := map[string]string{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, n := range names {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := run("open", n)
				if err != nil {
					t.Errorf("open %s: %v\n%s", n, err, out)
					return
				}
				m := mountRE.FindStringSubmatch(out)
				if m == nil {
					t.Errorf("open %s: no mount point in %q", n, out)
					return
				}
				mu.Lock()
				mounts[n] = m[1]
				mu.Unlock()
			}()
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
		return mounts
	}
	closeAll := func() {
		t.Helper()
		for _, n := range names {
			must("close", n)
		}
	}
	payload := func(n string) []byte {
		return bytes.Repeat([]byte("container "+n+"\n"), 20000) // about 300 KiB
	}

	mounts := openAll()
	seen := map[string]string{}
	for n, mp := range mounts {
		t.Logf("%s mounted at %s", n, mp)
		if other, dup := seen[mp]; dup {
			t.Errorf("%s and %s share the mount point %s", n, other, mp)
		}
		seen[mp] = n
	}
	if len(seen) != 3 {
		t.Fatalf("want 3 distinct mount points, got %v", mounts)
	}
	for n, mp := range mounts {
		if err := os.WriteFile(filepath.Join(mp, "who.txt"), payload(n), 0o644); err != nil {
			t.Fatalf("write to %s: %v", mp, err)
		}
	}

	status := must("status")
	t.Logf("status:\n%s", status)
	if got := strings.Count(status, "\topen\t") + strings.Count(status, " open "); got != 3 {
		t.Errorf("status lists %d open profiles, want 3:\n%s", got, status)
	}

	if out, err := run("open", "mt-a"); err == nil || !strings.Contains(out, "already open") {
		t.Errorf("a second open of mt-a: err=%v out=%q, want a refusal naming \"already open\"", err, out)
	}

	must("close", "mt-b")
	if _, err := os.Stat(mounts["mt-b"]); err == nil {
		t.Errorf("mt-b is closed but %s is still there", mounts["mt-b"])
	}
	for _, n := range []string{"mt-a", "mt-c"} {
		got, err := os.ReadFile(filepath.Join(mounts[n], "who.txt"))
		if err != nil || !bytes.Equal(got, payload(n)) {
			t.Errorf("after closing mt-b, %s lost its mount: err=%v", n, err)
		}
	}
	status = must("status")
	if strings.Count(status, " open ") != 2 {
		t.Errorf("after closing mt-b, status:\n%s", status)
	}
	must("close", "mt-a")
	must("close", "mt-c")
	time.Sleep(time.Second)

	// Everything was written before the close: reopen all three and read back.
	mounts = openAll()
	for n, mp := range mounts {
		got, err := os.ReadFile(filepath.Join(mp, "who.txt"))
		if err != nil {
			t.Errorf("%s: read back: %v", n, err)
			continue
		}
		if !bytes.Equal(got, payload(n)) {
			t.Errorf("%s holds the wrong bytes (%d): a write landed in another container", n, len(got))
		}
	}
	closeAll()
	for _, n := range names {
		out := must("verify", "--password-from", ref(n), file(n))
		t.Logf("verify %s: %s", n, strings.TrimSpace(out))
		if strings.Contains(strings.ToLower(out), "error") {
			t.Errorf("verify %s:\n%s", n, out)
		}
	}
}
