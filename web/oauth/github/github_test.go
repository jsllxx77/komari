package github

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/internal/ttlcache"
)

func TestAuthorizationStateExpiresAndIsSingleUse(t *testing.T) {
	g := &Github{}
	if err := g.Init(); err != nil {
		t.Fatalf("init: %v", err)
	}
	_, state := g.GetAuthorizationURL("")

	if _, ok := g.stateCache.Get(state); !ok {
		t.Fatal("state was not stored")
	}
	expiring := &Github{}
	expiring.stateCache = ttlcache.New[string, bool](time.Millisecond)
	_, short := expiring.GetAuthorizationURL("")
	time.Sleep(10 * time.Millisecond)
	if _, ok := expiring.stateCache.Get(short); ok {
		t.Fatal("expired state survived")
	}
	// The first callback consumes the state even though it fails later for
	// lacking a code; replaying the same state must then be rejected.
	if _, err := g.OnCallback(nil, state, map[string]string{}, ""); err == nil || err.Error() != "no code provided" {
		t.Fatalf("first callback error = %v, want %q", err, "no code provided")
	}
	if _, err := g.OnCallback(nil, state, map[string]string{"code": "x"}, ""); err == nil || err.Error() != "invalid state" {
		t.Fatalf("replayed callback error = %v, want %q", err, "invalid state")
	}
}
