// Package share serves the exFAT filesystem inside an unlocked container over
// SMB on a loopback address, and optionally mounts it in the file manager.
//
// It is a thin wrapper over github.com/go-fileshare/localshare, which holds
// the generic half (the random account, the address policy, signing and
// encryption, the mount, the ordered stop). What stays here is what belongs to
// the vault: the container as the device lent to the share, the theca names
// (server THECA, account prefix theca-), exFAT formatting, and the API its
// callers use.
//
// The data is decrypted on its way out, so only a loopback address is served.
// One random account is drawn per share; its password never leaves the
// process except to the OS mount service (and to RevealPassword, which lends a
// wiped copy, and the deprecated Password, for a caller that must hand it to
// another client).
//
// The package never closes the container: the caller does, after Stop.
package share

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-fileshare/localshare"
	exfat "github.com/go-filesystems/exfat"

	"github.com/go-theca/theca"
)

// UserPrefix starts the name of the one account a served container has. The
// rest is drawn at random for every share (Share.User): macOS replays a stale
// credential for a FIXED account name on 127.0.0.1, so a second mount in the
// same session failed with an authentication error (errno 80) whenever the
// name was the same as an earlier share's.
const UserPrefix = "theca-"

// serverName is the name the server gives itself to its clients.
const serverName = "THECA"

// ErrNoFilesystem is returned (wrapped) by Start when the container holds no
// exFAT filesystem.
var ErrNoFilesystem = errors.New("the container holds no exFAT filesystem")

// ErrNotMounted is returned by Share.Reveal when the share was not mounted or
// has been stopped.
var ErrNotMounted = localshare.ErrNotMounted

// Options configures Start.
type Options struct {
	Addr string        // address to listen on; "127.0.0.1:0" picks a free loopback port
	Name string        // share name (required)
	Sync time.Duration // commit the container this often; must be positive
	// Mount mounts the share in the file manager, with no password dialog. With
	// an unspecified Addr (0.0.0.0, ::) the local mount uses the loopback
	// address on the same port.
	Mount bool
	// Network allows an Addr that is not loopback. It is not a plain switch:
	// the server then REQUIRES message signing and encryption of every session
	// and of the share, so a client that cannot do both is refused. Anyone who
	// can reach the address and has the password can read and write the
	// container's files. False (the default): Addr must be loopback.
	Network bool
}

// Format lays an exFAT filesystem (label THECA) onto the whole logical volume
// of c, through the container itself: nothing decrypted is written anywhere
// else. It erases what the volume held. A volume too small for exFAT is
// refused. This is what `theca create --fs exfat` does, so a container made
// by any front end can be served by Start.
func Format(c *theca.Container) error {
	fsys, err := exfat.FormatImage(c, c.Size(), exfat.FormatConfig{Label: "THECA"})
	if err != nil {
		return err
	}
	return fsys.Close()
}

// CheckAddr refuses a malformed address, and unless network is set one that is
// not on the loopback interface: the share carries decrypted data, and beyond
// loopback it is served only with signing and encryption required (Network).
func CheckAddr(addr string, network bool) error {
	err := localshare.CheckAddr(addr, network)
	if err != nil && localshare.CheckAddr(addr, true) == nil {
		return fmt.Errorf("address %s: only a loopback address is served (the data is decrypted); Network (--network) serves another one, with signing and encryption required", addr)
	}
	return err
}

// Share is a running share. Create one with Start; end it with Stop.
type Share struct {
	ls       *localshare.Share
	password string
}

// URL is the share's address as a client on this machine reaches it, for
// example smb://127.0.0.1:58738/theca. With an unspecified listen address it
// names the loopback address on the same port.
func (s *Share) URL() string { return s.ls.URL() }

// Addr is the address the share listens on, as bound, for example
// 0.0.0.0:4455.
func (s *Share) Addr() string { return s.ls.Addr() }

// User is the account name of this share: UserPrefix and 8 random characters,
// different for every Start.
func (s *Share) User() string { return s.ls.User() }

// MountPath is where the share is mounted, or "" when it is not.
func (s *Share) MountPath() string { return s.ls.MountPath() }

// Done is closed when the share ends by itself: its context ended, the server
// failed or a commit failed. Stop closes it too.
func (s *Share) Done() <-chan struct{} { return s.ls.Done() }

// Err is the error that ended the share, nil while it runs or when it ended
// without one. Read it after Done is closed.
func (s *Share) Err() error { return s.ls.Err() }

// Stop unmounts (own 30 s context), closes the server, then closes the
// filesystem, which commits. It never closes the container. Calling it again
// returns the same result.
func (s *Share) Stop() error { return s.ls.Stop() }

// Start opens the exFAT filesystem inside c through the container itself,
// listens on o.Addr, serves it, and (with o.Mount) mounts it. The container
// is committed every o.Sync. ctx bounds the mount and, when it ends, ends the
// share (Done closes, Err is nil); Stop must still be called.
//
// A container with no exFAT inside is refused with ErrNoFilesystem. On any
// error nothing is left running, and c is untouched.
func Start(ctx context.Context, c *theca.Container, o Options) (*Share, error) {
	if err := CheckAddr(o.Addr, o.Network); err != nil {
		return nil, err
	}
	if o.Sync <= 0 {
		return nil, errors.New("sync must be positive")
	}
	s := &Share{}
	ls, err := localshare.ServeDevice(ctx, theca.Device(c), localshare.Options{
		Addr: o.Addr, Name: o.Name, ServerName: serverName, UserPrefix: UserPrefix,
		Network: o.Network, Mount: o.Mount, Every: o.Sync,
		Credential: func(cr localshare.Credential) error {
			s.password = string(cr.Password)
			return nil
		},
	})
	if errors.Is(err, localshare.ErrNoFilesystem) {
		return nil, fmt.Errorf("%w: %w", ErrNoFilesystem, errors.Unwrap(err))
	}
	if err != nil {
		return nil, err
	}
	s.ls = ls
	return s, nil
}

// Reveal opens the mounted share in the operating system's file manager. It
// returns ErrNotMounted when the share was not started with Options.Mount or
// has been stopped.
func (s *Share) Reveal() error { return s.ls.Reveal() }

// RevealPassword calls fn with a copy of the share's password, for a "show
// password" button. The copy is wiped when fn returns: do not keep it, and
// convert it to a string only for as long as it is shown. fn is not called
// after Stop, and Stop waits for a running fn.
func (s *Share) RevealPassword(fn func(password []byte)) { s.ls.RevealPassword(fn) }

// Password is the share's password. It is a secret: it exists for a caller
// that hands the account to another client (theca serve --credentials-to).
// Never show it, log it or put it in an argument.
//
// Deprecated: a Go string cannot be wiped. Use RevealPassword, which lends a
// []byte that is wiped on return. Password is kept for one minor version.
func (s *Share) Password() string { return s.password }
