package jsonrpc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/internal/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
)

// OnRpcRequest 是 /api/rpc2 的统一入口：GET 升级为 WebSocket，POST 处理单条/批量 JSON-RPC。
func OnRpcRequest(c *gin.Context) {
	// GET -> WebSocket
	if c.Request.Method == http.MethodGet {
		serveWebSocket(c)
		return
	}

	if c.Request.Method != http.MethodPost {
		c.JSON(http.StatusMethodNotAllowed, gin.H{"error": "method not allowed"})
		return
	}
	servePost(c)
}

// CallFromGin 供传统 gin handler / 路由桥转调 RPC 方法。
// 复用 IdentityMiddleware 已识别的 principal；未识别时兜底调用 IdentifyPrincipal。
func CallFromGin(c *gin.Context, method string, params any) *rpc.JsonRpcResponse {
	meta := buildContextMeta(c)
	req := &rpc.JsonRpcRequest{Version: rpc.RPC_VERSION, Method: method, Params: params}
	return dispatchWithSensitive(c.Request.Context(), c, meta, req)
}

// dispatchWithSensitive 在统一分发前对敏感方法补充二次验证，使各调用入口行为一致。
// 对已通过命名空间权限校验的敏感方法，要求调用方满足敏感操作 2FA。
// 校验基于 Principal(API Key 放行、未配置 2FA 的账号放行),Dispatch 仍为权威鉴权点。
//
// 2FA code 按"每请求"提取:优先取自本条 RPC 请求的 params(2fa_code/two_factor_code/otp),
// 这对 WebSocket 长连接尤其重要——每条敏感消息携带新鲜的 TOTP 码,避免连接级握手码过期或被复用;
// 缺失时回退到 X-2FA-Code / X-Two-Factor-Code 请求头与 query(REST/直连场景)。
//
// 若请求已被 RequireSensitive2FA 中间件校验过(sensitive_2fa_verified),则跳过,避免重复校验。
func dispatchWithSensitive(ctx context.Context, c *gin.Context, meta *rpc.ContextMeta, req *rpc.JsonRpcRequest) *rpc.JsonRpcResponse {
	if meta != nil && meta.Principal != nil && (c == nil || !c.GetBool("sensitive_2fa_verified")) &&
		rpc.IsSensitive(req.Method) && rpc.CheckPrincipal(meta.Principal, req.Method) {
		code := extractRequestTwoFACode(req)
		if code == "" && c != nil {
			code = headerTwoFACode(c)
		}
		if err := api.VerifySensitiveSession(meta.Principal.UserUUID, meta.SessionToken, meta.RemoteIP, code, meta.Principal.IsAPIKey); err != nil {
			return rpc.ErrorResponse(req.ID, rpc.PermissionDenied, err.Error(), nil)
		}
	}
	return Dispatch(ctx, meta, req)
}

// extractRequestTwoFACode 从单条 RPC 请求的命名参数中提取 2FA code。
// 仅支持对象(map)形式的 params;按 2fa_code / two_factor_code / otp 顺序查找。
func extractRequestTwoFACode(req *rpc.JsonRpcRequest) string {
	for _, key := range []string{"2fa_code", "two_factor_code", "otp"} {
		if v, ok := rpc.GetParamAs[string](req, key); ok && v != "" {
			return v
		}
	}
	return ""
}

// headerTwoFACode 从请求头兜底提取 2FA code(不读取 body,避免消费请求体)。
// 不再接受 ?2fa_code= 之类的查询参数：URL 会进反代日志和 Referer。
// 直连 POST 场景的验证码应放在 RPC params 里（见 extractRequestTwoFACode）。
func headerTwoFACode(c *gin.Context) string {
	if code := c.GetHeader("X-2FA-Code"); code != "" {
		return code
	}
	if code := c.GetHeader("X-Two-Factor-Code"); code != "" {
		return code
	}
	return ""
}

func serveWebSocket(c *gin.Context) {
	conn, err := api.UpgradeSafeConn(c, api.EnableWebSocketCompression)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"status": "error", "error": "Failed to upgrade to WebSocket." + err.Error()})
		return
	}
	defer conn.Close()

	// 连接级 ctx：读循环结束（断开、超限关闭）时取消，方法里的 ctx.Err() 检查才有意义。
	ctx, cancel := context.WithCancel(c.Request.Context())
	defer cancel()

	meta := buildContextMeta(c)
	conn.GetConn().SetReadLimit(rpcBodyLimit(meta))
	// 匿名连接每条消息都从按 IP 的令牌桶里扣一个令牌（与 HTTP 中间件共用）：
	// 升级时只扣一次的话，一条连接就能无限速地发请求。
	anonymous := meta == nil || meta.Principal == nil || meta.Principal.Type == rpc.PrincipalAnonymous
	clientIP := c.ClientIP()
	rejected := 0
	for {
		var req rpc.JsonRpcRequest
		readErr := conn.ReadJSON(&req)
		if readErr != nil {
			var se *json.SyntaxError
			var ute *json.UnmarshalTypeError
			if !errors.As(readErr, &se) && !errors.As(readErr, &ute) {
				// 其它视为连接/IO 错误，结束循环
				break
			}
		}
		if anonymous {
			if !anonRateLimiter.allow(clientIP, 1) {
				rejected++
				var id any
				if readErr == nil {
					id = req.ID
				}
				conn.WriteJSON(rpc.ErrorResponse(id, rpc.RateLimited, "rate limited", nil))
				if rejected >= maxConsecutiveRateLimitedWSMessages {
					// 持续超限的连接直接断开，不再为它解析消息。
					_ = conn.WriteControl(websocket.CloseMessage,
						websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "rate limited"),
						time.Now().Add(time.Second))
					break
				}
				continue
			}
			rejected = 0
		}
		if readErr != nil {
			conn.WriteJSON(rpc.ErrorResponse(nil, rpc.InvalidRequest, "bad request: "+readErr.Error(), nil))
			continue
		}
		if jerr := req.Validate(); jerr != nil {
			conn.WriteJSON(jerr.ResponseWithID(req.ID))
			continue
		}
		// 同步写：SafeConn 内部有锁，串行写避免响应乱序与并发竞态。
		conn.WriteJSON(dispatchWithSensitive(ctx, c, meta, &req))
	}
}

// maxConsecutiveRateLimitedWSMessages 是匿名 WebSocket 连续被限速多少条消息后断开连接。
const maxConsecutiveRateLimitedWSMessages = 20

func servePost(c *gin.Context) {
	meta := buildContextMeta(c)
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, rpcBodyLimit(meta)))
	if err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		c.JSON(status, rpc.ErrorResponse(nil, rpc.ParseError, "read body error", err.Error()))
		return
	}
	requests, jerr := rpc.ParseRequests(body)
	if jerr != nil {
		c.JSON(http.StatusBadRequest, jerr.Response())
		return
	}
	if limit := rpcBatchLimit(meta); len(requests) > limit {
		c.JSON(http.StatusBadRequest, rpc.ErrorResponse(nil, rpc.InvalidRequest,
			fmt.Sprintf("batch too large: at most %d requests per call", limit), nil))
		return
	}
	// 匿名来源按批量条数额外扣减令牌（中间件已扣 1 个）。
	if meta != nil && meta.Principal != nil && meta.Principal.Type == rpc.PrincipalAnonymous {
		if !anonRateLimiter.charge(c.ClientIP(), len(requests)-1) {
			c.JSON(http.StatusTooManyRequests, rpc.ErrorResponse(nil, rpc.InvalidRequest, "Too many requests, please slow down.", nil))
			return
		}
	}

	responses := make([]*rpc.JsonRpcResponse, 0, len(requests))
	for _, rreq := range requests {
		responses = append(responses, dispatchWithSensitive(c.Request.Context(), c, meta, rreq))
	}
	// 单条直接对象，批量数组（符合 JSON-RPC 2.0）。
	if len(responses) == 1 {
		c.JSON(http.StatusOK, responses[0])
	} else {
		c.JSON(http.StatusOK, responses)
	}
}

const (
	// maxAnonymousRPCBody 限制匿名调用方单个 HTTP 请求体或 WebSocket 消息的大小。
	maxAnonymousRPCBody int64 = 1 << 20
	// maxRPCBody 限制已认证调用方单个 HTTP 请求体或 WebSocket 消息的大小。
	maxRPCBody int64 = 32 << 20
)

// rpcBodyLimit 按调用主体返回允许的请求大小，匿名访客使用更严格的限制。
func rpcBodyLimit(meta *rpc.ContextMeta) int64 {
	if meta == nil || meta.Principal == nil || meta.Principal.Type == rpc.PrincipalAnonymous {
		return maxAnonymousRPCBody
	}
	return maxRPCBody
}

const (
	// maxAnonymousRPCBatch 限制匿名单次 JSON-RPC 批量请求的条数。
	maxAnonymousRPCBatch = 20
	// maxAuthenticatedRPCBatch 限制已认证调用方的批量条数。
	maxAuthenticatedRPCBatch = 200
)

// rpcBatchLimit 返回本次调用允许的最大批量条数。
func rpcBatchLimit(meta *rpc.ContextMeta) int {
	if meta == nil || meta.Principal == nil || meta.Principal.Type == rpc.PrincipalAnonymous {
		return maxAnonymousRPCBatch
	}
	return maxAuthenticatedRPCBatch
}

// BuildContextMeta constructs an *rpc.ContextMeta from a Gin request context.
func BuildContextMeta(c *gin.Context) *rpc.ContextMeta {
	return buildContextMeta(c)
}

func requestOriginFromGin(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	host := strings.TrimSpace(c.GetHeader("X-Forwarded-Host"))
	if idx := strings.Index(host, ","); idx >= 0 {
		host = strings.TrimSpace(host[:idx])
	}
	if host == "" {
		host = strings.TrimSpace(c.Request.Host)
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\") {
		return ""
	}
	scheme := strings.TrimSpace(c.GetHeader("X-Forwarded-Proto"))
	if idx := strings.Index(scheme, ","); idx >= 0 {
		scheme = strings.TrimSpace(scheme[:idx])
	}
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		if c.Request.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	return scheme + "://" + host
}

// buildContextMeta 从 gin.Context 构建 *rpc.ContextMeta。
// 复用 IdentityMiddleware 已识别的 principal(api.GetPrincipal)；若未识别则兜底调用
// api.IdentifyPrincipal。填充 principal、Permission(兼容)、User、各 UUID、token 等字段。
func buildContextMeta(c *gin.Context) *rpc.ContextMeta {
	// 优先读取中间件已识别的 principal；未识别时兜底自行识别(如 /api/rpc2 请求)。
	p := api.GetPrincipal(c)
	if p == nil {
		p = api.IdentifyPrincipal(c)
	}

	meta := &rpc.ContextMeta{
		Principal:     p,
		Permission:    p.PrimaryRole(), // 兼容现有 handler 与 Dispatch
		RemoteIP:      c.ClientIP(),
		UserAgent:     c.GetHeader("User-Agent"),
		RequestOrigin: requestOriginFromGin(c),
	}

	// 根据主体类型填充具体字段。
	switch p.Type {
	case rpc.PrincipalUser:
		meta.UserUUID = p.UserUUID
		if session, err := c.Cookie("session_token"); err == nil && session != "" {
			meta.SessionToken = session
			if user, err := accounts.GetUserBySession(session); err == nil {
				meta.User = &user
			}
		}
	case rpc.PrincipalAgent:
		meta.ClientUUID = p.ClientUUID
		// 尝试提取 client token(用于某些 handler 需要原始 token 的场景)。
		// 优先查询参数 ?Authorization=<token>，再尝试 Bearer header。
		if token := c.Query("Authorization"); token != "" {
			meta.ClientToken = token
		} else if auth := c.GetHeader("Authorization"); auth != "" && len(auth) > len("Bearer ") {
			meta.ClientToken = auth[len("Bearer "):]
		}
	}

	// 临时分享访问许可。
	meta.TempShareValid = hasTempShareAccess(c)
	// 请求头里的 2FA 验证码（REST 路由桥场景，例如保存设置时带 X-2FA-Code）。
	meta.TwoFACode = headerTwoFACode(c)
	return meta
}

// hasTempShareAccess 校验 temp_key cookie 是否为有效的临时分享访问许可。
func hasTempShareAccess(c *gin.Context) bool {
	tempKey, err := c.Cookie("temp_key")
	if err != nil || tempKey == "" {
		return false
	}
	expireAt, err := config.GetAs[int64]("tempory_share_token_expire_at", 0)
	if err != nil {
		return false
	}
	allowKey, err := config.GetAs[string]("tempory_share_token", "")
	if err != nil || allowKey == "" || len(tempKey) != len(allowKey) || subtle.ConstantTimeCompare([]byte(tempKey), []byte(allowKey)) != 1 {
		return false
	}
	return expireAt >= time.Now().Unix()
}
