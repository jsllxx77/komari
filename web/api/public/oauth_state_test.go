package public

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestOAuthStateIsSingleUse(t *testing.T) {
	rememberOAuthState("state-1", oauthStateRecord{Kind: oauthIntentBind, UserUUID: "user-1"})

	record, ok := takeOAuthState("state-1")
	if !ok {
		t.Fatal("state record was not found")
	}
	if record.Kind != oauthIntentBind || record.UserUUID != "user-1" {
		t.Fatalf("unexpected record: %#v", record)
	}

	if _, ok := takeOAuthState("state-1"); ok {
		t.Fatal("state record was reusable")
	}
	if _, ok := takeOAuthState(""); ok {
		t.Fatal("an empty state must never match")
	}
	if _, ok := takeOAuthState("never-issued"); ok {
		t.Fatal("an unknown state must not match")
	}
}

func TestOAuthCallbackRejectsLegacyQQState(t *testing.T) {
	setupOAuthTestRouter(t)
	registerMockProvider(t)
	for _, query := range []string{"ks=known", "ks=known&state=other"} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/api/oauth_callback?"+query, nil)
		c.Request.AddCookie(&http.Cookie{Name: "oauth_state", Value: "known"})
		OAuthCallback(c)
		if w.Code != http.StatusBadRequest || hasSessionCookie(w) {
			t.Fatalf("accepted legacy state: %d, %s", w.Code, w.Body.String())
		}
	}
}
