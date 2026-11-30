package share

import (
	"context"
	"errors"
	"testing"
)

func TestRevealPassword(t *testing.T) {
	c := newContainer(t, true)
	s, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	var seen string
	s.RevealPassword(func(pw []byte) {
		got = pw
		seen = string(pw)
	})
	if seen != s.Password() || len(seen) < 30 {
		t.Fatalf("RevealPassword gave %d chars, Password %d", len(seen), len(s.Password()))
	}
	if !wiped(got) {
		t.Fatal("the copy was not wiped when the callback returned")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	s.RevealPassword(func([]byte) { t.Fatal("called after Stop") })
}

func TestRevealNotMounted(t *testing.T) {
	c := newContainer(t, true)
	s, err := Start(context.Background(), c, opts())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if err := s.Reveal(); !errors.Is(err, ErrNotMounted) {
		t.Fatalf("Reveal without a mount: %v", err)
	}
}

func wiped(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return len(b) > 0
}
