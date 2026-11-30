package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/go-authn/secretsource"
	"github.com/go-theca/theca"
	"github.com/go-theca/theca/share"
)

// credentials is what serve writes for whoever mounts the share: the
// GUI's automount, or a person reading the file.
type credentials struct {
	URL      string `json:"url"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// formatFS lays an exFAT filesystem onto a freshly created container when
// asked to (create has already refused any other --fs value).
func formatFS(c *theca.Container, kind string) error {
	if kind != "exfat" {
		return nil
	}
	return share.Format(c)
}

// writeCredentials creates path with mode 0600, refusing an existing file.
func writeCredentials(path string, cr credentials) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	data, _ := json.Marshal(cr) // three strings: cannot fail
	_, werr := f.Write(append(data, '\n'))
	return errors.Join(werr, f.Close())
}

// credentialsJSON renders cr as the same JSON object the file holds, into a
// byte slice the caller wipes (json.Marshal would copy the password into a
// string it cannot wipe). The password is quoted by hand; the URL and user are
// not secret and go through the encoder.
func credentialsJSON(cr credentials, pw []byte) []byte {
	u, _ := json.Marshal(cr.URL) // a string: cannot fail
	n, _ := json.Marshal(cr.User)
	b := append([]byte(`{"url":`), u...)
	b = append(b, `,"user":`...)
	b = append(b, n...)
	b = append(b, `,"password":"`...)
	const hex = "0123456789abcdef"
	for _, c := range pw {
		switch {
		case c == '"' || c == '\\':
			b = append(b, '\\', c)
		case c < 0x20:
			b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
		default:
			b = append(b, c)
		}
	}
	return append(b, '"', '}')
}

// checkCredentialsTo refuses, before anything is unlocked or started, a
// reference serve cannot keep its promise with: it must be writable AND
// deletable at stop (a KeePassXC delete only moves the entry to the Recycle
// Bin, after a confirmation, so the password would outlive the share).
func checkCredentialsTo(ref string) error {
	r, err := secretsource.Parse(ref)
	if err != nil {
		return fmt.Errorf("--credentials-to: %w", err)
	}
	if r.Scheme == "keychain" || (r.Scheme == "secretservice" && r.Attrs == "") {
		return nil
	}
	return fmt.Errorf("--credentials-to: %s: cannot be used, the entry is deleted at stop; use keychain:SERVICE/ACCOUNT or secretservice:SERVICE/ACCOUNT", r.Scheme+":")
}

// storeCredentials writes the account to the secret store. An entry that is
// already there is never touched (it is not ours to delete): the caller must
// not delete after errors.Is(err, secretsource.ErrExists).
func storeCredentials(ctx context.Context, ref string, cr credentials, pw []byte) error {
	data := credentialsJSON(cr, pw)
	defer clear(data)
	err := storeSecret(ctx, ref, data, secretsource.StoreOptions{})
	if errors.Is(err, secretsource.ErrExists) {
		return fmt.Errorf("--credentials-to: %s already holds an entry (a serve that was killed leaves its entry behind): delete it, or give another reference: %w", ref, err)
	}
	return err
}

// removeCredentials deletes the entry; one that is already gone is success.
// The context is fresh: serve's own is cancelled by the signal that stops it.
func removeCredentials(ref string) error {
	err := deleteSecret(context.Background(), ref)
	if errors.Is(err, secretsource.ErrNotFound) {
		return nil
	}
	return err
}

// sharer is what serve needs of a running share: *share.Share, or a test's fake.
type sharer interface {
	URL() string
	Addr() string
	User() string
	RevealPassword(fn func(password []byte))
	MountPath() string
	Done() <-chan struct{}
	Stop() error
}

// Seams the tests replace.
var (
	stopSignals = func(ctx context.Context) (context.Context, context.CancelFunc) {
		return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	}
	// startShare keeps a nil *share.Share from becoming a non-nil interface.
	startShare = func(ctx context.Context, c *theca.Container, o share.Options) (sharer, error) {
		sh, err := share.Start(ctx, c, o)
		if err != nil {
			return nil, err
		}
		return sh, nil
	}
)

func serveCmd() *cobra.Command {
	var s secrets
	var addr, name, credOut, credTo string
	var every time.Duration
	var doMount, network bool
	cmd := &cobra.Command{
		Use:   "serve FILE",
		Short: "Serve the container's filesystem over SMB on a loopback address (or, with --network, any) until interrupted",
		Long: "Unlock the container and serve the exFAT filesystem inside it over SMB on a\n" +
			"loopback address (--network: any address, with signing AND encryption\n" +
			"required of every client), until Ctrl-C. One account is drawn at random, never printed\n" +
			"or passed as an argument. --mount mounts the share in the file manager\n" +
			"(Finder, GNOME Files, Explorer) with no password dialog, and unmounts it at\n" +
			"stop; --credentials-to stores the URL, user and password as one JSON entry\n" +
			"in the OS secret store (keychain:SERVICE/ACCOUNT, secretservice:SERVICE/ACCOUNT)\n" +
			"for another client and deletes it at stop. Writes are committed to the\n" +
			"container every --sync, and when the server stops.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if credOut == "" && credTo == "" && !doMount {
				return errors.New("nothing could reach the share: give --mount, or --credentials-to to put its account in the secret store")
			}
			if credTo != "" {
				if err := checkCredentialsTo(credTo); err != nil {
					return err
				}
			}
			if err := share.CheckAddr(addr, network); err != nil {
				return err
			}
			if every <= 0 {
				return errors.New("--sync must be positive")
			}
			c, f, err := open(cmd, args[0], &s, true)
			if err != nil {
				return err
			}
			ctx, stop := stopSignals(cmd.Context())
			defer stop()
			sh, err := startShare(ctx, c, share.Options{Addr: addr, Name: name, Sync: every, Mount: doMount, Network: network})
			if err != nil {
				if errors.Is(err, share.ErrNoFilesystem) {
					err = fmt.Errorf("%w (create one with --fs exfat)", err)
				}
				return closeBoth(c, f, err)
			}
			if credOut != "" {
				var err error
				sh.RevealPassword(func(pw []byte) {
					// The credentials file format holds a string: this one copy is the
					// price of the legacy --credentials-out, which is itself deprecated.
					err = writeCredentials(credOut, credentials{URL: sh.URL(), User: sh.User(), Password: string(pw)})
				})
				if err != nil {
					return closeBoth(c, f, errors.Join(err, sh.Stop()))
				}
				defer os.Remove(credOut)
			}
			var credDel func() error
			if credTo != "" {
				var err error
				sh.RevealPassword(func(pw []byte) {
					err = storeCredentials(ctx, credTo, credentials{URL: sh.URL(), User: sh.User()}, pw)
				})
				if err != nil {
					// Anything but "already there" may have left a half-written entry.
					if !errors.Is(err, secretsource.ErrExists) {
						err = errors.Join(err, removeCredentials(credTo))
					}
					return closeBoth(c, f, errors.Join(err, sh.Stop()))
				}
				credDel = func() error { return removeCredentials(credTo) }
			}
			if network {
				where := "it was handed to the file manager"
				switch {
				case credTo != "":
					where = "it is in the secret store entry " + credTo
				case credOut != "":
					where = "it is in --credentials-out"
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: --network: listening on %s; anyone on the network who can reach it and has the password can read and write the container's files (every client must sign and encrypt); %s\n", sh.Addr(), where)
			}
			out := cmd.OutOrStdout()
			switch {
			case credTo != "":
				fmt.Fprintf(out, "serving %s (credentials in %s); Ctrl-C to stop\n", sh.URL(), credTo)
			case credOut != "":
				fmt.Fprintf(out, "serving %s (credentials in %s); Ctrl-C to stop\n", sh.URL(), credOut)
			default:
				fmt.Fprintf(out, "serving %s; Ctrl-C to stop\n", sh.URL())
			}
			if p := sh.MountPath(); p != "" {
				fmt.Fprintf(out, "mounted at %s\n", p)
			}
			<-sh.Done()
			err = sh.Stop()
			if credDel != nil {
				err = errors.Join(err, credDel())
			}
			return closeBoth(c, f, err)
		},
	}
	// Set before unlockFlags, whose deprecation warnings wrap PreRunE.
	cmd.PreRunE = func(c *cobra.Command, _ []string) error {
		if c.Flags().Changed("credentials-out") {
			fmt.Fprintln(c.ErrOrStderr(), "Flag --credentials-out is deprecated: it writes the password in plaintext to a file; use --credentials-to with keychain:SERVICE/ACCOUNT or secretservice:SERVICE/ACCOUNT")
		}
		return nil
	}
	s.unlockFlags(cmd)
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:0", "loopback address to listen on (port 0: a free one)")
	cmd.Flags().StringVar(&name, "share", "theca", "share name")
	cmd.Flags().StringVar(&credTo, "credentials-to", "", "store the share's URL, user and password (one JSON entry) in the secret store, deleted at stop: keychain:SERVICE/ACCOUNT or secretservice:SERVICE/ACCOUNT")
	cmd.Flags().StringVar(&credOut, "credentials-out", "", "DEPRECATED, use --credentials-to: write the share's URL, user and password here as plaintext (mode 0600, removed at exit)")
	cmd.Flags().MarkHidden("credentials-out")
	cmd.MarkFlagsMutuallyExclusive("credentials-out", "credentials-to")
	cmd.Flags().BoolVar(&network, "network", false, "allow a --addr that is not loopback: signing and encryption are then REQUIRED of every client")
	cmd.Flags().BoolVar(&doMount, "mount", false, "mount the share in the file manager (no password dialog) and unmount it at stop")
	cmd.Flags().DurationVar(&every, "sync", 5*time.Second, "commit writes to the container this often")
	return cmd
}
