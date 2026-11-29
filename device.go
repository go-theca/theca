package theca

import volume "github.com/go-volumes/interface"

// device lends a Container to a consumer that reads, writes and syncs it but
// must not close it.
type device struct{ c *Container }

// Device lends c as a volume.Borrowed: the borrower reads and writes the
// logical volume, Sync commits the container, and nothing it does can close c
// (a Borrowed has no Close: the lender owns the keys and the wiping). It is how
// a share serves the filesystem inside c (go-fileshare/localshare).
func Device(c *Container) volume.Borrowed { return device{c} }

func (d device) ReadAt(p []byte, off int64) (int, error)  { return d.c.ReadAt(p, off) }
func (d device) WriteAt(p []byte, off int64) (int, error) { return d.c.WriteAt(p, off) }
func (d device) Size() (int64, error)                     { return d.c.Size(), nil }
func (d device) Sync() error                              { return d.c.Sync() }
