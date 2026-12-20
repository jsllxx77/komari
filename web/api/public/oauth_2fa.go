package public

import (
	"html"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/web/oauth"
)

// The legacy HTML form and 1.7.0 JSON API share the same single-use challenge.
const oauth2FAPagePath = "/api/oauth/2fa"

var oauth2FAVerify = accounts.Verify2FaWithOptions

const oauth2FAHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Two-factor authentication</title>
</head>
<body>
<h1>Two-factor authentication</h1>
<p>%s</p>
<form method="post" action="` + oauth2FAPagePath + `">
<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required autofocus>
<button type="submit">Verify</button>
</form>
</body>
</html>
`

func renderOAuth2FAForm(c *gin.Context, status int, message string) {
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	c.Header("X-Content-Type-Options", "nosniff")
	c.String(status, oauth2FAHTML, html.EscapeString(message))
}

// OAuth2FAForm 返回最简的验证码输入页。
func OAuth2FAForm(c *gin.Context) {
	token, _ := c.Cookie(oauth2FACookieName)
	if _, ok := oauth.GetPending2FA(token); !ok {
		setOAuthCookie(c, oauth2FACookieName, "", -1)
		c.Redirect(http.StatusFound, "/")
		return
	}
	renderOAuth2FAForm(c, http.StatusOK, "Enter the 6-digit code from your authenticator app.")
}
