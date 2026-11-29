package share

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	smb2 "github.com/cloudsoda/go-smb2"
	exfat "github.com/go-filesystems/exfat"

	"github.com/go-theca/theca"
	"github.com/go-theca/theca/internal/kdf"
)

func TestMain(m *testing.M) {
	// Small Argon2id profiles: the production table is 2 GiB and up.
	kdf.Table = [3]kdf.Profile{{Time: 1, MemKiB: 64, Threads: 1}, {Time: 2, MemKiB: 64, Threads: 2}, {Time: 1, MemKiB: 128, Threads: 1}}
	os.Exit(m.Run())
}

// newContainer creates a 4 MiB container, formatted with exFAT or left raw.
// The container is closed at the end of the test, never by the share.
func newContainer(t *testing.T, withFS bool) *theca.Container {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "c.theca"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(4 << 20); err != nil {
		t.Fatal(err)
	}
	c, _, err := theca.Create(theca.FileBacking{File: f}, theca.CreateOptions{
		Sectors: (4 << 20) / theca.SectorSize, Password: []byte("correct horse"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); f.Close() })
	if withFS {
		if err := Format(c); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestFormat(t *testing.T) {
	c := newContainer(t, true)
	fsys, err := exfat.OpenReader(c, c.Size())
	if err != nil {
		t.Fatalf("no exFAT after Format: %v", err)
	}
	fsys.Close()
	// Too small for exFAT: refused.
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "s.theca"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Truncate(1 << 20)
	small, _, err := theca.Create(theca.FileBacking{File: f}, theca.CreateOptions{Sectors: 1, Password: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	if err := Format(small); err == nil {
		t.Fatal("a one-sector volume was formatted")
	}
}

func opts() Options {
	return Options{Addr: "127.0.0.1:0", Name: "theca", Sync: 10 * time.Millisecond}
}

// userRE is what an account name looks like: the prefix and 8 base32 characters.
var userRE = regexp.MustCompile(`^theca-[a-z2-7]{8}$`)

func TestStartStop(t *testing.T) {
	c := newContainer(t, true)
	s, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s.URL(), "smb://127.0.0.1:") || !strings.HasSuffix(s.URL(), "/theca") {
		t.Fatalf("URL %q", s.URL())
	}
	if !userRE.MatchString(s.User()) || len(s.Password()) < 30 || s.MountPath() != "" {
		t.Fatalf("user %q, password %d chars, mount %q", s.User(), len(s.Password()), s.MountPath())
	}
	if s.Err() != nil {
		t.Fatalf("Err while running: %v", s.Err())
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s.URL(), "smb://"), "/theca")
	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", host, err)
	}
	conn.Close()
	time.Sleep(50 * time.Millisecond) // let a few syncs run
	select {
	case <-s.Done():
		t.Fatal("Done closed while running")
	default:
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil { // idempotent
		t.Fatal(err)
	}
	<-s.Done()
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	// The port is closed, and the container is still open and usable.
	if conn, err := net.DialTimeout("tcp", host, time.Second); err == nil {
		conn.Close()
		t.Fatal("still listening after Stop")
	}
	if err := c.Sync(); err != nil {
		t.Fatalf("container after Stop: %v", err)
	}
	fsys, err := exfat.OpenReader(c, c.Size())
	if err != nil {
		t.Fatalf("filesystem after Stop: %v", err)
	}
	fsys.Close()
}

func TestStartRefusals(t *testing.T) {
	good := newContainer(t, true)
	raw := newContainer(t, false)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	with := func(f func(*Options)) Options { o := opts(); f(&o); return o }
	for name, tc := range map[string]struct {
		c *theca.Container
		o Options
	}{
		"network address": {good, with(func(o *Options) { o.Addr = "0.0.0.0:0" })},
		"hostname":        {good, with(func(o *Options) { o.Addr = "example.org:0" })},
		"bad address":     {good, with(func(o *Options) { o.Addr = "nope" })},
		"zero sync":       {good, with(func(o *Options) { o.Sync = 0 })},
		"port in use":     {good, with(func(o *Options) { o.Addr = busy.Addr().String() })},
		"empty name":      {good, with(func(o *Options) { o.Name = "" })},
		"raw volume":      {raw, opts()},
	} {
		s, err := Start(context.Background(), tc.c, tc.o)
		if err == nil {
			s.Stop()
			t.Errorf("%s: accepted", name)
		}
		if name == "raw volume" && (!errors.Is(err, ErrNoFilesystem) || !strings.HasPrefix(err.Error(), "the container holds no exFAT filesystem: ")) {
			t.Errorf("raw volume: %v", err)
		}
	}
	// Refusals left the good container usable: it still serves.
	s, err := Start(context.Background(), good, opts())
	if err != nil {
		t.Fatalf("after refusals: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	// localhost is a loopback name.
	if err := CheckAddr("localhost:0", false); err != nil {
		t.Fatal(err)
	}
	// Without Network a refusal names it; with it any well-formed address passes.
	if err := CheckAddr("0.0.0.0:4455", false); err == nil || !strings.Contains(err.Error(), "--network") {
		t.Fatalf("0.0.0.0 without Network: %v", err)
	}
	for _, addr := range []string{"0.0.0.0:4455", "[::]:4455", "192.0.2.7:4455", "example.org:4455"} {
		if err := CheckAddr(addr, true); err != nil {
			t.Errorf("%s with Network: %v", addr, err)
		}
	}
	if err := CheckAddr("nope", true); err == nil {
		t.Error("a malformed address passed with Network")
	}
}

// dial opens an SMB session to the share as a client that is not ours, with the
// given account.
func dial(t *testing.T, s *Share, user, password string, dialect uint16) (*smb2.Share, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := &smb2.Dialer{
		Negotiator: smb2.Negotiator{SpecifiedDialect: dialect},
		Initiator:  &smb2.NTLMInitiator{User: user, Password: password},
	}
	sess, err := d.Dial(ctx, strings.TrimSuffix(strings.TrimPrefix(s.URL(), "smb://"), "/theca"))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { sess.Logoff() })
	return sess.Mount("theca")
}

// Beyond loopback the server requires signing AND encryption: a client that
// can do both is served, one that cannot encrypt (SMB 2.1) is refused.
func TestNetworkRequiresSigningAndEncryption(t *testing.T) {
	c := newContainer(t, true)
	o := opts()
	o.Addr, o.Network = "0.0.0.0:0", true
	s, err := Start(context.Background(), c, o)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if _, port, _ := net.SplitHostPort(s.Addr()); port == "" || !strings.HasPrefix(s.URL(), "smb://127.0.0.1:") {
		t.Fatalf("Addr %q, URL %q", s.Addr(), s.URL())
	}
	// 3.1.1, the client does not ask for signing: the server insists.
	fs, err := dial(t, s, s.User(), s.Password(), 0x0311)
	if err != nil {
		t.Fatalf("a signing, encrypting client was refused: %v", err)
	}
	if err := fs.WriteFile("hello.txt", []byte("over the network"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := fs.ReadFile("hello.txt"); err != nil || string(b) != "over the network" {
		t.Fatalf("read back %q: %v", b, err)
	}
	fs.Umount()
	// 2.1 cannot encrypt: refused at the session or at the tree connect.
	if fs, err := dial(t, s, s.User(), s.Password(), 0x0210); err == nil {
		fs.Umount()
		t.Fatal("a client that cannot encrypt reached the share")
	}
}

// On loopback encryption is not imposed: a 2.1 client is served.
func TestLoopbackRequiresSigningOnly(t *testing.T) {
	c := newContainer(t, true)
	s, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, dialect := range []uint16{0x0210, 0x0302, 0x0311} {
		fs, err := dial(t, s, s.User(), s.Password(), dialect)
		if err != nil {
			t.Fatalf("dialect %#x: a loopback client was refused: %v", dialect, err)
		}
		if err := fs.WriteFile("hello.txt", []byte("signed"), 0o644); err != nil {
			t.Fatalf("dialect %#x: %v", dialect, err)
		}
		fs.Umount()
	}
}

// A commit that fails ends the share and reports it: the container is closed
// under it, so the next tick's Sync is refused.
func TestShareEndsWhenTheCommitFails(t *testing.T) {
	c := newContainer(t, true)
	s, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the share outlived a failing commit")
	}
	if s.Err() == nil {
		t.Fatal("no error after a failing commit")
	}
	s.Stop()
}

// Every share has its own account name: macOS replays a stale credential for a
// fixed name on 127.0.0.1 and fails the second mount with errno 80.
func TestEveryShareHasItsOwnAccountName(t *testing.T) {
	c := newContainer(t, true)
	s1, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	u1 := s1.User()
	s1.Stop()
	s2, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Stop()
	if u1 == s2.User() || !userRE.MatchString(u1) || !userRE.MatchString(s2.User()) {
		t.Fatalf("two shares named %q and %q", u1, s2.User())
	}
	if _, err := dial(t, s2, s2.User(), s2.Password(), 0x0311); err != nil {
		t.Fatalf("its own name does not log in: %v", err)
	}
	if _, err := dial(t, s2, u1, s2.Password(), 0x0311); err == nil {
		t.Fatal("another share's account name logged in")
	}
}

// TestLiveRepeatedNetworkMounts mounts a REAL network share ten times in one
// process: start, mount, unmount, stop. A fixed account name made the second
// one fail on macOS. It mounts volumes on this machine, so it runs only when
// asked:
//
//	THECA_SHARE_LIVE=1 go test -count=1 -run TestLiveRepeatedNetworkMounts -v ./share
func TestLiveRepeatedNetworkMounts(t *testing.T) {
	if os.Getenv("THECA_SHARE_LIVE") == "" {
		t.Skip("set THECA_SHARE_LIVE=1 to mount real shares")
	}
	c := newContainer(t, true)
	o := opts()
	o.Addr, o.Network, o.Mount = "0.0.0.0:0", true, true
	for i := 0; i < 10; i++ {
		s, err := Start(context.Background(), c, o)
		if err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		t.Logf("round %d: %s mounted at %s", i, s.User(), s.MountPath())
		if s.MountPath() == "" {
			t.Fatalf("round %d: not mounted", i)
		}
		if err := s.Stop(); err != nil {
			t.Fatalf("round %d: stop: %v", i, err)
		}
	}
}

// A write of exactly 64 KiB as the FIRST request on a handle is served at every
// dialect (go-filesystems/smb#70: the credit check counted the fixed part of the
// WRITE request, so the first 64 KiB write was refused; fixed in smb v0.17.1).
func TestFirstWriteOf64KiB(t *testing.T) {
	c := newContainer(t, true)
	s, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	data := make([]byte, 64<<10)
	for i := range data {
		data[i] = byte(i * 7)
	}
	for _, dialect := range []uint16{0x0210, 0x0302, 0x0311} {
		fs, err := dial(t, s, s.User(), s.Password(), dialect)
		if err != nil {
			t.Fatalf("dialect %#x: %v", dialect, err)
		}
		name := fmt.Sprintf("first-%x.bin", dialect)
		f, err := fs.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := f.Write(data); err != nil || n != len(data) {
			t.Fatalf("dialect %#x: a first write of %d bytes: %d, %v", dialect, len(data), n, err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := fs.ReadFile(name); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("dialect %#x: read back %d bytes: %v", dialect, len(got), err)
		}
		fs.Umount()
	}
}
