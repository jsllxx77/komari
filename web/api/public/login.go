package public

import (
	"encoding/json"

	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/internal/config"
	"github.com/komari-monitor/komari/utils"
	logger "github.com/komari-monitor/komari/utils/log"
	"github.com/komari-monitor/komari/web/api"

	"github.com/gin-gonic/gin"
)

type LoginRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	TwoFa        string `json:"2fa_code"`
	RecoveryCode string `json:"recovery_code"`
}

const sessionCookieMaxAge = 2592000

// maxLoginBodySize 限制登录请求体大小；登录接口无需认证即可访问。
const maxLoginBodySize = 64 << 10

// loginNow 可在测试中替换，便于控制限流窗口。
var loginNow = time.Now

// loginFailureSleep 抽成变量，测试可替换以避免真的等待。
var loginFailureSleep = func(d time.Duration) {
	if d > 0 {
		time.Sleep(d)
	}
}

// sharedKeyLastWarn 记录上次“共享限流键”告警的 unix 秒，0 表示尚未告警。
var sharedKeyLastWarn atomic.Int64

func setSessionCookie(c *gin.Context, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "session_token",
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   utils.GetScheme(c) == "https",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func Login(c *gin.Context) {
	DisablePasswordLogin, _ := config.GetAs[bool](config.DisablePasswordLoginKey, false)
	if DisablePasswordLogin {
		api.RespondError(c, http.StatusForbidden, "Password login is disabled")
		return
	}

	clientIP := c.ClientIP()
	warnSharedLimiterKey(clientIP, c.Request.RemoteAddr)

	bodyBytes, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxLoginBodySize))
	if err != nil {
		api.RespondError(c, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	var data LoginRequest
	err = json.Unmarshal(bodyBytes, &data)
	if err != nil {
		api.RespondError(c, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	if data.Username == "" || data.Password == "" {
		api.RespondError(c, http.StatusBadRequest, "Invalid request body: Username and password are required")
		return
	}

	now := loginNow()
	allowed, retryAfter, res := loginAttempts.Begin(clientIP, data.Username, now)
	if !allowed {
		c.Header("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
		api.RespondError(c, http.StatusTooManyRequests, "Too many failed login attempts, please try again later")
		return
	}

	ua := auditlog.Truncate(strings.TrimSpace(c.Request.UserAgent()), 160)
	if limited, retryAfter := accounts.CheckLoginRateLimit(data.Username, clientIP); limited {
		loginAttempts.Cancel(res)
		msg := fmt.Sprintf("Login blocked (rate limit): username=%s", auditlog.Truncate(data.Username, 64))
		if ua != "" {
			msg += ", ua=" + ua
		}
		auditlog.Log(clientIP, "", msg, "warn")
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		api.RespondError(c, http.StatusTooManyRequests, fmt.Sprintf("Too many login attempts. Try again in %d seconds.", retryAfter))
		return
	}

	uuid, success := accounts.CheckPassword(data.Username, data.Password)
	if !success {
		accounts.RecordLoginFailure(data.Username, clientIP)
		// 用户名来自未认证请求，截断后再写入审计日志。
		msg := fmt.Sprintf("Login failed (password): username=%s, reason=invalid credentials", auditlog.Truncate(data.Username, 64))
		if ua != "" {
			msg += ", ua=" + ua
		}
		auditlog.Log(clientIP, "", msg, "warn")
		recordLoginFailure(res, clientIP, data.Username, now)
		api.RespondError(c, http.StatusUnauthorized, "Invalid credentials")
		return
	}
	// 2FA
	user, err := accounts.GetUserByUUID(uuid)
	if err != nil {
		loginAttempts.Cancel(res)
		api.RespondError(c, http.StatusInternalServerError, "Failed to load account")
		return
	}
	userLabel := auditlog.FormatUser(user.Username, uuid)
	used2FA := user.TwoFactor != ""
	var twoFAResult *accounts.Verify2FAResult
	if used2FA { // 开启了2FA
		twoFaInput := strings.TrimSpace(data.TwoFa)
		if twoFaInput == "" {
			twoFaInput = strings.TrimSpace(data.RecoveryCode)
		}
		if twoFaInput == "" {
			loginAttempts.Cancel(res)
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":       "error",
				"message":      "2FA code is required",
				"requires_2fa": true,
			})
			return
		}
		factorResult, verifyErr := accounts.Verify2FaWithOptions(uuid, twoFaInput, accounts.Verify2FAOptions{
			AllowRecoveryCode: true,
			PreventReplay:     true,
			CheckRateLimit:    true,
			ClientIP:          clientIP,
		})
		if verifyErr != nil {
			loginAttempts.Cancel(res)
			api.RespondError(c, http.StatusInternalServerError, "Failed to verify 2FA: "+verifyErr.Error())
			return
		}
		if factorResult.RateLimited {
			loginAttempts.Cancel(res)
			msg := fmt.Sprintf("Login failed (password): user=%s, reason=2FA rate limited", userLabel)
			if ua != "" {
				msg += ", ua=" + ua
			}
			auditlog.Log(clientIP, uuid, msg, "warn")
			c.Header("Retry-After", strconv.Itoa(factorResult.RetryAfterSeconds))
			api.RespondError(c, http.StatusTooManyRequests, fmt.Sprintf("Too many failed 2FA attempts. Try again in %d seconds.", factorResult.RetryAfterSeconds))
			return
		}
		if factorResult.Replayed {
			loginAttempts.Cancel(res)
			msg := fmt.Sprintf("Login failed (password): user=%s, reason=replayed 2FA code", userLabel)
			if ua != "" {
				msg += ", ua=" + ua
			}
			auditlog.Log(c.ClientIP(), uuid, msg, "warn")
			api.RespondError(c, http.StatusUnauthorized, "This 2FA code has already been used. Please wait for the next code.")
			return
		}
		if !factorResult.Valid {
			msg := fmt.Sprintf("Login failed (password): user=%s, reason=invalid 2FA code", userLabel)
			if ua != "" {
				msg += ", ua=" + ua
			}
			auditlog.Log(clientIP, uuid, msg, "warn")
			recordLoginFailure(res, clientIP, data.Username, now)
			api.RespondError(c, http.StatusUnauthorized, "Invalid 2FA code")
			return
		}
		twoFAResult = factorResult
	}
	// Create session
	accounts.ResetLoginRateLimit(data.Username, clientIP)
	session, err := accounts.CreateSession(uuid, sessionCookieMaxAge, c.Request.UserAgent(), clientIP, "password")
	if err != nil {
		loginAttempts.Cancel(res)
		api.RespondError(c, http.StatusInternalServerError, "Failed to create session: "+err.Error())
		return
	}
	if twoFAResult != nil && twoFAResult.Method == "totp" {
		accounts.GrantStepUp(session, uuid, clientIP)
	}
	loginAttempts.ConfirmSuccess(res, now)
	setSessionCookie(c, session, sessionCookieMaxAge)
	msg := fmt.Sprintf("Logged in (password): user=%s, 2fa=%t", userLabel, used2FA)
	if used2FA && twoFAResult != nil {
		msg = fmt.Sprintf("Logged in (password): user=%s, 2fa=%s", userLabel, twoFAResult.Method)
		if twoFAResult.Method == "recovery_code" {
			msg += fmt.Sprintf(", recovery_codes_remaining=%d", twoFAResult.RecoveryRemaining)
		}
	}
	if ua != "" {
		msg += ", ua=" + ua
	}
	auditlog.Log(c.ClientIP(), uuid, msg, "login")
	if twoFAResult != nil && twoFAResult.Method == "recovery_code" {
		api.RespondSuccess(c, gin.H{"recovery_code_used": true, "recovery_codes_remaining": twoFAResult.RecoveryRemaining})
		return
	}
	api.RespondSuccess(c, nil)
}

// recordLoginFailure 确认一次失败登录，必要时写入审计日志，并按用户名维度的
// 失败次数在响应前附加延迟。
func recordLoginFailure(res *loginReservation, clientIP, username string, now time.Time) {
	if loginAttempts.ConfirmFailure(res, now) {
		auditlog.Log(clientIP, "", fmt.Sprintf("password login blocked for %s after %d failed attempts", loginFailureWindow, loginFailureLimit), "warn")
	}
	loginFailureSleep(loginAttempts.FailureDelay(username, now))
}

// warnSharedLimiterKey 在 ClientIP 退化为回环地址或直接对端地址（说明
// X-Forwarded-For 没有传过来，所有客户端共用一个限流键）时告警，每小时最多一次。
func warnSharedLimiterKey(clientIP, remoteAddr string) {
	sharedKeyWarnOnce(clientIP, remoteAddr, time.Now(), func(message string) {
		logger.Warnf("login", "%s", message)
	})
}

func sharedKeyWarnOnce(clientIP, remoteAddr string, now time.Time, warn func(string)) bool {
	if !sharedLimiterKey(clientIP, remoteAddr) {
		return false
	}
	nowUnix := now.Unix()
	for {
		last := sharedKeyLastWarn.Load()
		if last != 0 && nowUnix-last < int64(time.Hour/time.Second) {
			return false
		}
		if sharedKeyLastWarn.CompareAndSwap(last, nowUnix) {
			break
		}
	}
	if warn != nil {
		warn(fmt.Sprintf("login rate limiter key is shared: ClientIP %q equals the peer %q and X-Forwarded-For is missing; if this peer is a reverse proxy, list it in --trusted-proxies and make it send X-Forwarded-For", clientIP, remoteAddr))
	}
	return true
}

// sharedLimiterKey 判断 ClientIP 是否说明限流键被共享：解析结果是回环地址，
// 或者就是直接对端自身且该对端为回环/私有地址（通常是没传 XFF 的反向代理）。
func sharedLimiterKey(clientIP, remoteAddr string) bool {
	ip := net.ParseIP(strings.TrimSpace(clientIP))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.Trim(strings.TrimSpace(remoteAddr), "[]")
	}
	peer := net.ParseIP(host)
	if peer == nil || !peer.Equal(ip) {
		return false
	}
	return peer.IsPrivate() || peer.IsLoopback()
}

func Logout(c *gin.Context) {
	session, _ := c.Cookie("session_token")
	actorUUID := ""
	msg := "Logged out"
	if session != "" {
		if user, err := accounts.GetUserBySession(session); err == nil {
			actorUUID = user.UUID
			msg = fmt.Sprintf("Logged out: user=%s, session=%s", auditlog.FormatUser(user.Username, user.UUID), auditlog.MaskToken(session))
		} else {
			msg = fmt.Sprintf("Logged out: session=%s", auditlog.MaskToken(session))
		}
	}
	accounts.DeleteSession(session)
	setSessionCookie(c, "", -1)
	auditlog.Log(c.ClientIP(), actorUUID, msg, "logout")
	c.Redirect(302, "/")
}
