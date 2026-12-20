package qq_test

import (
	"net/url"
	"testing"

	"github.com/komari-monitor/komari/web/oauth"
	"github.com/komari-monitor/komari/web/oauth/factory"
	"github.com/komari-monitor/komari/web/oauth/generic"
)

// QQ was removed in 1.7.0. Exercise redirect integrity with the supported
// generic provider and ensure loading providers never re-enables QQ.
func TestAuthorizationURLCarriesStateInRedirectURI(t *testing.T) {
	oauth.All()
	if _, ok := factory.GetConstructor("qq"); ok {
		t.Fatal("legacy QQ OAuth provider is still registered")
	}
	checkRedirect(t, "https://panel.example.com/api/oauth_callback")
}

func TestAuthorizationURLKeepsExistingQuery(t *testing.T) {
	checkRedirect(t, "https://panel.example.com/api/oauth_callback?from=oauth")
}

func checkRedirect(t *testing.T, callback string) {
	t.Helper()
	provider := &generic.Generic{}
	if err := provider.Init(); err != nil {
		t.Fatal(err)
	}
	defer provider.Destroy()
	authURL, state := provider.GetAuthorizationURL(callback)
	u, err := url.Parse(authURL)
	if err != nil || state == "" || u.Query().Get("state") != state || u.Query().Get("redirect_uri") != callback {
		t.Fatalf("invalid state or redirect URI in %q (%v)", authURL, err)
	}
}
