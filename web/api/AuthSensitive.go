package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/pkg/rpc"
	logger "github.com/komari-monitor/komari/utils/log"
)

// Sensitive2FAOptions configures step-up verification behavior for sensitive operations.
type Sensitive2FAOptions struct {
	AllowRecoveryCode bool
	AllowStepUp       bool
}

func requireSensitive2FAMiddleware(opts Sensitive2FAOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		res, err := VerifySensitive2FAWithOpts(c, opts)
		if err != nil {
			RespondSensitive2FAError(c, err)
			c.Abort()
			return
		}
		// 标记已通过校验，避免 RPC 边界重复校验
		c.Set("sensitive_2fa_verified", true)
		if res != nil && res.Method != "" {
			c.Set("sensitive_2fa_method", res.Method)
		}
		c.Next()
	}
}

func RequireSensitive2FA() gin.HandlerFunc {
	return requireSensitive2FAMiddleware(Sensitive2FAOptions{AllowStepUp: true})
}

func RequireSensitive2FAOrRecovery() gin.HandlerFunc {
	return requireSensitive2FAMiddleware(Sensitive2FAOptions{AllowRecoveryCode: true, AllowStepUp: false})
}

// RequireStrictSensitive2FA requires a fresh 2FA verification (step-up session grant is never accepted).
func RequireStrictSensitive2FA(allowRecoveryCode bool) gin.HandlerFunc {
	return requireSensitive2FAMiddleware(Sensitive2FAOptions{
		AllowRecoveryCode: allowRecoveryCode,
		AllowStepUp:       false,
	})
}

// RespondSensitive2FAError writes a standardized error response for 2FA failures,
// including the Retry-After header when rate limited.
func RespondSensitive2FAError(c *gin.Context, err error) {
	var se *sensitive2FAError
	if errors.As(err, &se) && se.retryAfter > 0 {
		c.Header("Retry-After", strconv.Itoa(se.retryAfter))
	}
	RespondError(c, statusCodeOf2FAError(err), err.Error())
}

// VerifySensitive2FACore 传输无关的 2FA 校验核心。
// API Key 豁免;未启用 2FA 的用户放行;其余需要有效 code 并强制走速率限制。
func VerifySensitive2FACore(userUUID, code string, isAPIKey bool) error {
	if isAPIKey {
		return nil
	}
	if userUUID == "" {
		return err2FARequired()
	}
	user, err := accounts.GetUserByUUID(userUUID)
	if err != nil {
		return err
	}
	if user.TwoFactor == "" {
		return nil
	}
	if code == "" {
		return err2FARequired()
	}
	res, err := accounts.Verify2FaWithOptions(userUUID, code, accounts.Verify2FAOptions{
		PreventReplay:  true,
		CheckRateLimit: true,
	})
	if err != nil {
		return err
	}
	if res.RateLimited {
		return &sensitive2FAError{
			status:     http.StatusTooManyRequests,
			retryAfter: res.RetryAfterSeconds,
			message:    fmt.Sprintf("Too many failed 2FA attempts. Try again in %d seconds.", res.RetryAfterSeconds),
		}
	}
	if !res.Valid {
		return err2FAInvalid()
	}
	return nil
}

func getSessionToken(c *gin.Context) string {
	if session := c.GetString("session"); session != "" {
		return session
	}
	if session, err := c.Cookie("session_token"); err == nil && session != "" {
		return session
	}
	return ""
}

// VerifySensitive2FA gin 适配层，从 Context 提取参数后委托核心校验（支持当前会话的 Step-Up 宽限窗口）。
func VerifySensitive2FA(c *gin.Context) error {
	_, err := VerifySensitive2FAWithOpts(c, Sensitive2FAOptions{AllowStepUp: true})
	return err
}

// VerifySensitive2FAWithOptions 支持速率限制及可选恢复码校验的敏感操作验证。
func VerifySensitive2FAWithOptions(c *gin.Context, allowRecoveryCode bool) (*accounts.Verify2FAResult, error) {
	return VerifySensitive2FAWithOpts(c, Sensitive2FAOptions{
		AllowRecoveryCode: allowRecoveryCode,
		AllowStepUp:       !allowRecoveryCode,
	})
}

// VerifySensitive2FAWithOpts validates second-factor authorization for sensitive routes.
func VerifySensitive2FAWithOpts(c *gin.Context, opts Sensitive2FAOptions) (*accounts.Verify2FAResult, error) {
	_, isAPIKey := c.Get("api_key")
	if p := GetPrincipal(c); p != nil && p.IsAPIKey {
		isAPIKey = true
	}
	if isAPIKey {
		return &accounts.Verify2FAResult{Valid: true, Method: "api_key"}, nil
	}
	uuidRaw, _ := c.Get("uuid")
	userUUID, _ := uuidRaw.(string)
	if userUUID == "" {
		return nil, err2FARequired()
	}
	user, err := accounts.GetUserByUUID(userUUID)
	if err != nil {
		return nil, err
	}
	if user.TwoFactor == "" {
		return &accounts.Verify2FAResult{Valid: true, Method: "none"}, nil
	}

	code := get2FACode(c)
	if code == "" && opts.AllowRecoveryCode {
		code = getRecoveryCode(c)
	}
	if code == "" && opts.AllowStepUp {
		if session := getSessionToken(c); session != "" {
			if _, ok := accounts.GetStepUpExpiry(session, userUUID, c.ClientIP()); ok {
				return &accounts.Verify2FAResult{Valid: true, Method: "step_up"}, nil
			}
		}
	}
	if code == "" {
		return nil, err2FARequired()
	}

	res, err := accounts.Verify2FaWithOptions(userUUID, code, accounts.Verify2FAOptions{
		PreventReplay:     true,
		AllowRecoveryCode: opts.AllowRecoveryCode,
		CheckRateLimit:    true,
		ClientIP:          c.ClientIP(),
	})
	if err != nil {
		return nil, err
	}
	if res.RateLimited {
		return nil, &sensitive2FAError{
			status:     http.StatusTooManyRequests,
			retryAfter: res.RetryAfterSeconds,
			message:    fmt.Sprintf("Too many failed 2FA attempts. Try again in %d seconds.", res.RetryAfterSeconds),
		}
	}
	if !res.Valid {
		return nil, err2FAInvalid()
	}
	if res.Method == "totp" {
		if session := getSessionToken(c); session != "" {
			accounts.GrantStepUp(session, userUUID, c.ClientIP())
		}
	}
	return res, nil
}

func getRecoveryCode(c *gin.Context) string {
	if code, ok := c.Get("recovery_code"); ok {
		if codeString, ok := code.(string); ok && codeString != "" {
			return codeString
		}
	}
	if code := c.GetHeader("X-Recovery-Code"); code != "" {
		return code
	}
	return twoFactorCodeFromBody(c, "recovery_code")
}

// max2FACodeBodyPeek 是查找验证码时允许预读的请求体上限。
// 该中间件在需要敏感操作二次验证的请求上运行，不能无上限地缓冲请求体。
const max2FACodeBodyPeek = 64 << 10

// allowQueryTwoFactorCode 控制是否仍从 URL 查询参数读取 2FA 验证码。
// 从 URL 取码会把验证码写进反代日志和 Referer，下个版本会移除；
// 当前保留是为了兼容尚未适配的前端，改成 false 即立即关闭。
var allowQueryTwoFactorCode = true

var query2FADeprecationOnce sync.Once

// twoFactorBodyKeys 是请求体里可以携带验证码的字段名。
var twoFactorBodyKeys = []string{"2fa_code", "two_factor_code", "otp"}

// TwoFactorCodeFromRequest 从请求头或请求体读取验证码，不接受查询参数。
// 供不经过敏感操作中间件的接口（例如 step-up 验证）使用。
func TwoFactorCodeFromRequest(c *gin.Context) string {
	if code := twoFactorCodeFromHeader(c); code != "" {
		return code
	}
	return twoFactorCodeFromBody(c, twoFactorBodyKeys...)
}

// TwoFactorCodeForEnable 读取启用 2FA 时提交的验证码。
// 依次查找请求头、请求体（额外接受 code 字段）；都没有时，过渡期内回退到
// URL 查询参数 code / 2fa_code —— 官方前端仍用 /api/admin/2fa/enable?code=...。
// 查询参数与敏感操作中间件共用 allowQueryTwoFactorCode 开关和弃用告警。
func TwoFactorCodeForEnable(c *gin.Context) string {
	if code := twoFactorCodeFromHeader(c); code != "" {
		return code
	}
	if code := twoFactorCodeFromBody(c, "2fa_code", "two_factor_code", "otp", "code"); code != "" {
		return code
	}
	return twoFactorCodeFromQuery(c, "code", "2fa_code")
}

func get2FACode(c *gin.Context) string {
	if code, ok := c.Get("2fa_code"); ok {
		if codeString, ok := code.(string); ok && codeString != "" {
			return codeString
		}
	}
	if code := twoFactorCodeFromHeader(c); code != "" {
		return code
	}
	if code := twoFactorCodeFromQuery(c, twoFactorBodyKeys...); code != "" {
		return code
	}
	return twoFactorCodeFromBody(c, twoFactorBodyKeys...)
}

func twoFactorCodeFromHeader(c *gin.Context) string {
	if code := c.GetHeader("X-2FA-Code"); code != "" {
		return code
	}
	return c.GetHeader("X-Two-Factor-Code")
}

// twoFactorCodeFromQuery 在 allowQueryTwoFactorCode 打开时从 URL 查询参数取码，
// 并只打印一次弃用告警。
func twoFactorCodeFromQuery(c *gin.Context, keys ...string) string {
	if !allowQueryTwoFactorCode {
		return ""
	}
	for _, key := range keys {
		if code := c.Query(key); code != "" {
			query2FADeprecationOnce.Do(func() {
				logger.Warnf("auth", "2FA code from the URL query is deprecated and will be rejected in a future release; send X-2FA-Code or 2fa_code in the body instead")
			})
			return code
		}
	}
	return ""
}

// twoFactorCodeFromBody 从 JSON 请求体中按 keys 的顺序读取验证码。
// 预读有上限的前缀，再把未读部分拼回去，保证下游 handler 仍能读到完整请求体。
func twoFactorCodeFromBody(c *gin.Context, keys ...string) string {
	if c.Request.Body == nil || c.Request.Method == http.MethodGet {
		return ""
	}
	original := c.Request.Body
	prefix, err := io.ReadAll(io.LimitReader(original, max2FACodeBodyPeek+1))
	c.Request.Body = prefixedBody{Reader: io.MultiReader(bytes.NewReader(prefix), original), Closer: original}
	if err != nil || len(prefix) == 0 || len(prefix) > max2FACodeBodyPeek {
		return ""
	}
	var body map[string]interface{}
	if err := json.Unmarshal(prefix, &body); err != nil {
		return ""
	}
	for _, key := range keys {
		if value, ok := body[key].(string); ok && value != "" {
			return value
		}
	}
	return ""
}

// RequireSensitive2FAFromContext 供 handler 内部对"按内容决定是否敏感"的接口
// 做二次校验（例如只修改了安全相关配置项的设置保存）。code 为本次请求带来的验证码。
func RequireSensitive2FAFromContext(ctx context.Context, code string) error {
	meta := rpc.MetaFromContext(ctx)
	if meta == nil || meta.Principal == nil {
		return errors.New("missing caller identity")
	}
	return VerifySensitiveSession(meta.Principal.UserUUID, meta.SessionToken, meta.RemoteIP, code, meta.Principal.IsAPIKey)
}

// VerifySensitiveSession shares a single IP-bound grant across REST and RPC.
func VerifySensitiveSession(uuid, session, ip, code string, isKey bool) error {
	if !isKey && uuid != "" && session != "" && code == "" {
		if _, ok := accounts.GetStepUpExpiry(session, uuid, ip); ok {
			return nil
		}
	}
	if err := VerifySensitive2FACore(uuid, code, isKey); err != nil {
		return err
	}
	if !isKey && code != "" && session != "" {
		accounts.GrantStepUp(session, uuid, ip)
	}
	return nil
}

func err2FARequired() error {
	return &sensitive2FAError{status: http.StatusUnauthorized, message: "2FA code is required"}
}

func err2FAInvalid() error {
	return &sensitive2FAError{status: http.StatusUnauthorized, message: "Invalid 2FA code"}
}

func statusCodeOf2FAError(err error) int {
	var se *sensitive2FAError
	if errors.As(err, &se) && se.status != 0 {
		return se.status
	}
	return http.StatusUnauthorized
}

type sensitive2FAError struct {
	status     int
	retryAfter int
	message    string
}

func (e *sensitive2FAError) Error() string {
	return e.message
}
