package admin

import (
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/internal/ttlcache"
	"github.com/komari-monitor/komari/web/api"
)

func currentSessionToken(c *gin.Context) string {
	if session := c.GetString("session"); session != "" {
		return session
	}
	if session, err := c.Cookie("session_token"); err == nil && session != "" {
		return session
	}
	return ""
}

func Get2FAStatus(c *gin.Context) {
	userUUID := c.GetString("uuid")
	status, err := accounts.Get2FAStatus(userUUID)
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to get 2FA status: "+err.Error())
		return
	}
	c.Header("Cache-Control", "no-store")
	status.WindowSeconds = int64(accounts.StepUpVerificationTTL.Seconds())
	if status.Enabled {
		if session := currentSessionToken(c); session != "" {
			if exp, ok := accounts.GetStepUpExpiry(session, userUUID, c.ClientIP()); ok {
				status.StepUpExpiresAt = &exp
				status.StepUpValidUntil = exp.Unix()
			}
		}
	}
	api.RespondSuccess(c, status)
}

func Setup2FA(c *gin.Context) {
	userUUID := c.GetString("uuid")
	res, err := accounts.Start2FASetup(userUUID)
	if err != nil {
		if errors.Is(err, accounts.Err2FAAlreadyEnabled) {
			api.RespondError(c, http.StatusConflict, err.Error())
			return
		}
		api.RespondError(c, http.StatusInternalServerError, "Failed to setup 2FA: "+err.Error())
		return
	}
	api.RespondSuccess(c, res)
}

// pending2FASecrets 保存"已生成但尚未确认"的 2FA 密钥，键为账号 UUID。
// 密钥只存在服务端：以前它放在客户端 cookie 里，拿到会话的人可以自己挑一个
// 密钥、算出对应的 TOTP 覆盖掉已有的 2FA，而户主的改密也不会撤销它。
var pending2FASecrets = ttlcache.New[string, string](10 * time.Minute)

func Generate2FA(c *gin.Context) {
	uuid := c.GetString("uuid")
	if uuid == "" {
		api.RespondError(c, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	user, err := accounts.GetUserByUUID(uuid)
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to load account: "+err.Error())
		return
	}
	if user.TwoFactor != "" {
		// 更换密钥必须先停用：停用需要当前 TOTP，这条路径不能被绕过。
		api.RespondError(c, http.StatusConflict, "2FA is already enabled; disable it before generating a new secret")
		return
	}
	secret, img, err := accounts.Generate2Fa()
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to generate 2FA: "+err.Error())
		return
	}
	pending2FASecrets.Set(uuid, secret, ttlcache.DefaultExpiration)
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Type", "image/png")
	c.Writer.WriteHeader(http.StatusOK)
	_ = png.Encode(c.Writer, img)
}

func Enable2FA(c *gin.Context) {
	userUUID := c.GetString("uuid")
	if userUUID == "" {
		api.RespondError(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req struct {
		SetupToken string `json:"setup_token"`
		Code       string `json:"code"`
		TwoFa      string `json:"2fa_code"`
	}
	codeFromRequest := api.TwoFactorCodeForEnable(c)
	if c.Request.Body != nil {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			api.RespondError(c, http.StatusBadRequest, "Invalid request body: "+err.Error())
			return
		}
	}

	if req.SetupToken == "" {
		enableLegacy2FA(c, userUUID, codeFromRequest)
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.TwoFa)
	}
	if code == "" {
		api.RespondError(c, http.StatusBadRequest, "2FA code is required")
		return
	}
	codes, err := accounts.Confirm2FASetup(userUUID, req.SetupToken, code)
	if err != nil {
		switch {
		case errors.Is(err, accounts.Err2FAAlreadyEnabled):
			api.RespondError(c, http.StatusConflict, err.Error())
		case errors.Is(err, accounts.Err2FASetupInvalid), errors.Is(err, accounts.Err2FACodeInvalid):
			api.RespondError(c, http.StatusBadRequest, err.Error())
		default:
			api.RespondError(c, http.StatusInternalServerError, "Failed to enable 2FA: "+err.Error())
		}
		return
	}
	finish2FASetup(c, userUUID, codes)
}

func enableLegacy2FA(c *gin.Context, uuid, code string) {
	secret, ok := pending2FASecrets.Get(uuid)
	if !ok {
		api.RespondError(c, http.StatusBadRequest, "2FA setup expired, generate a new secret first")
		return
	}

	if code == "" {
		api.RespondError(c, http.StatusBadRequest, "2FA code is required")
		return
	}

	usedStep, valid, err := accounts.Validate2FACodeForSecret(uuid, secret, code)
	if errors.Is(err, accounts.ErrTooMany2FAAttempts) {
		api.RespondError(c, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to verify 2FA code: "+err.Error())
		return
	}
	if !valid {
		api.RespondError(c, http.StatusBadRequest, "Invalid 2FA code")
		return
	}

	// 把启用时用过的时间窗记为已使用，这个验证码不能紧接着再用于登录或敏感操作。
	codes, err := accounts.Enable2FaWithRecoveryCodes(uuid, secret, usedStep)
	if err != nil {
		if errors.Is(err, accounts.Err2FAAlreadyEnabled) {
			api.RespondError(c, http.StatusConflict, "2FA is already enabled")
			return
		}
		api.RespondError(c, http.StatusInternalServerError, "Failed to enable 2FA: "+err.Error())
		return
	}

	finish2FASetup(c, uuid, codes)
}

func finish2FASetup(c *gin.Context, userUUID string, codes []string) {
	pending2FASecrets.Delete(userUUID)
	if session := currentSessionToken(c); session != "" {
		if err := accounts.DeleteOtherSessions(userUUID, session); err != nil {
			auditlog.Log(c.ClientIP(), userUUID, "failed to revoke other sessions after enabling 2FA: "+err.Error(), "warn")
		}
		accounts.GrantStepUp(session, userUUID, c.ClientIP())
	}
	auditlog.Log(c.ClientIP(), userUUID, "2FA enabled: user="+auditlog.FormatUserUUID(userUUID), "warn")

	api.RespondSuccessMessage(c, "2FA enabled successfully", gin.H{"recovery_codes": codes})
}

func Verify2FAStepUp(c *gin.Context) {
	userUUID := c.GetString("uuid")
	if userUUID == "" {
		api.RespondError(c, http.StatusUnauthorized, "Unauthorized")
		return
	}
	user, err := accounts.GetUserByUUID(userUUID)
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to load user: "+err.Error())
		return
	}
	if user.TwoFactor == "" {
		api.RespondSuccess(c, gin.H{"verified": true})
		return
	}

	var req struct {
		Code  string `json:"code"`
		TwoFa string `json:"2fa_code"`
	}
	if c.Request.Body != nil {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			api.RespondError(c, http.StatusBadRequest, "Invalid request body: "+err.Error())
			return
		}
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.TwoFa)
	}
	if code == "" {
		code = strings.TrimSpace(c.GetHeader("X-2FA-Code"))
	}
	if code == "" {
		api.RespondError(c, http.StatusBadRequest, "2FA code is required")
		return
	}

	res, err := accounts.Verify2FaWithOptions(userUUID, code, accounts.Verify2FAOptions{
		PreventReplay:  true,
		CheckRateLimit: true,
		ClientIP:       c.ClientIP(),
	})
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to verify 2FA: "+err.Error())
		return
	}
	if res.RateLimited {
		c.Header("Retry-After", strconv.Itoa(res.RetryAfterSeconds))
		api.RespondError(c, http.StatusTooManyRequests, fmt.Sprintf("Too many failed 2FA attempts. Try again in %d seconds.", res.RetryAfterSeconds))
		return
	}
	if res.Replayed {
		api.RespondError(c, http.StatusUnauthorized, accounts.Err2FAReplay.Error())
		return
	}
	if !res.Valid {
		api.RespondError(c, http.StatusUnauthorized, "Invalid 2FA code")
		return
	}

	session := currentSessionToken(c)
	expiresAt := accounts.GrantStepUp(session, userUUID, c.ClientIP())
	resp := gin.H{"verified": true}
	if !expiresAt.IsZero() {
		resp["step_up_expires_at"] = expiresAt
	}
	api.RespondSuccess(c, resp)
}

func Revoke2FAStepUp(c *gin.Context) {
	if session := currentSessionToken(c); session != "" {
		accounts.RevokeStepUpBySession(session)
	}
	api.RespondSuccess(c, gin.H{"verified": false})
}

func Regenerate2FARecoveryCodes(c *gin.Context) {
	userUUID := c.GetString("uuid")
	codes, err := accounts.RegenerateRecoveryCodes(userUUID)
	if err != nil {
		if errors.Is(err, accounts.Err2FANotEnabled) {
			api.RespondError(c, http.StatusBadRequest, err.Error())
			return
		}
		api.RespondError(c, http.StatusInternalServerError, "Failed to regenerate recovery codes: "+err.Error())
		return
	}
	auditlog.Log(c.ClientIP(), userUUID, "2FA recovery codes regenerated: user="+auditlog.FormatUserUUID(userUUID), "warn")
	api.RespondSuccessMessage(c, "Recovery codes regenerated", gin.H{"recovery_codes": codes})
}

func Disable2FA(c *gin.Context) {
	userUUID := c.GetString("uuid")
	if err := accounts.Disable2Fa(userUUID); err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to disable 2FA: "+err.Error())
		return
	}
	if session := currentSessionToken(c); session != "" {
		_ = accounts.DeleteOtherSessions(userUUID, session)
	}
	method := c.GetString("sensitive_2fa_method")
	msg := "2FA disabled: user=" + auditlog.FormatUserUUID(userUUID)
	if method != "" {
		msg += ", method=" + method
	}
	auditlog.Log(c.ClientIP(), userUUID, msg, "warn")
	api.RespondSuccess(c, "")
}
