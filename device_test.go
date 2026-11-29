package theca

import (
	"bytes"
	"testing"

	"github.com/go-theca/theca/internal/kdf"
)

// Device lends the logical volume: reads and writes go through the container,
// Size is its volume size, Sync commits, and the device has no way to close it.
func TestDevice(t *testing.T) {
	saved := kdf.Table
	t.Cleanup(func() { kdf.Table = saved })
	kdf.Table = [3]kdf.Profile{{Time: 1, MemKiB: 64, Threads: 1}, {Time: 2, MemKiB: 64, Threads: 2}, {Time: 1, MemKiB: 128, Threads: 1}}
	f := newMem(1 << 20)
	c, _, err := Create(f, CreateOptions{Sectors: 64, Password: []byte("correct horse")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	d := Device(c)
	size, err := d.Size()
	if err != nil || size != c.Size() {
		t.Fatalf("Size %d, %v; container %d", size, err, c.Size())
	}
	want := []byte("lent, not given")
	if n, err := d.WriteAt(want, 4096); err != nil || n != len(want) {
		t.Fatalf("WriteAt: %d, %v", n, err)
	}
	if err := d.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	got := make([]byte, len(want))
	if n, err := d.ReadAt(got, 4096); err != nil || n != len(got) || !bytes.Equal(got, want) {
		t.Fatalf("ReadAt: %q %d, %v", got, n, err)
	}
	if _, ok := d.(interface{ Close() error }); ok {
		t.Fatal("a lent device can close the container")
	}
	// The container is still open and holds what was written through the device.
	back := make([]byte, len(want))
	if _, err := c.ReadAt(back, 4096); err != nil || !bytes.Equal(back, want) {
		t.Fatalf("container read back %q: %v", back, err)
	}
}
