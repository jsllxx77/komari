package api

import (
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/accounts"

	"github.com/pquerna/otp/totp"
)

// TestMain（共享内存 SQLite）定义在 principal_test.go 中。

const stepUpTestSecret = "JBSWY3DPEHPK3PXP"

func stepUpTestUser(t *testing.T, username string, with2FA bool) (string, string) {
	t.Helper()
	user, err := accounts.CreateAccount(username, "Secret-password1")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	t.Cleanup(func() {
		accounts.Forget2FAState(user.UUID)
		_ = accounts.DeleteOtherSessions(user.UUID, "")
		_ = accounts.DeleteAccountByUsername(username)
	})
	if with2FA {
		if err := accounts.Enable2Fa(user.UUID, stepUpTestSecret); err != nil {
			t.Fatalf("enable 2fa: %v", err)
		}
	}
	session, err := accounts.CreateSession(user.UUID, 3600, "test", "127.0.0.1", "password")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return user.UUID, session
}

func TestSensitive2FARequiresCodeWithoutStepUp(t *testing.T) {
	uuid, session := stepUpTestUser(t, "stepup-none", true)

	err := VerifySensitiveSession(uuid, session, "127.0.0.1", "", false)
	if err == nil || !strings.Contains(err.Error(), "2FA code is required") {
		t.Fatalf("expected a 2FA requirement, got %v", err)
	}
}

func TestSensitive2FAUsesStepUpWindow(t *testing.T) {
	uuid, session := stepUpTestUser(t, "stepup-window", true)

	accounts.GrantStepUp(session, uuid, "127.0.0.1")
	if err := VerifySensitiveSession(uuid, session, "127.0.0.1", "", false); err != nil {
		t.Fatalf("fresh step-up window should pass without a code, got %v", err)
	}

	if err := VerifySensitiveSession(uuid, session, "192.0.2.3", "", false); err == nil {
		t.Fatal("grant crossed client IPs")
	}
	accounts.RevokeStepUpBySession(session)
	if err := VerifySensitiveSession(uuid, session, "127.0.0.1", "", false); err == nil {
		t.Fatal("an expired step-up window must require a code again")
	}
}

func TestSensitive2FAFreshCodeExtendsStepUp(t *testing.T) {
	uuid, session := stepUpTestUser(t, "stepup-code", true)

	code, err := totp.GenerateCode(stepUpTestSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	if err := VerifySensitiveSession(uuid, session, "127.0.0.1", code, false); err != nil {
		t.Fatalf("valid code rejected: %v", err)
	}
	expiry, ok := accounts.GetStepUpExpiry(session, uuid, "127.0.0.1")
	if !ok || time.Until(expiry) < accounts.StepUpVerificationTTL-time.Minute {
		t.Fatalf("missing or short grant: %v", expiry)
	}
}

func TestSensitive2FAWrongCodeRejected(t *testing.T) {
	uuid, session := stepUpTestUser(t, "stepup-wrong", true)

	err := VerifySensitiveSession(uuid, session, "127.0.0.1", "000000", false)
	if err == nil || !strings.Contains(err.Error(), "Invalid 2FA code") {
		t.Fatalf("expected invalid code error, got %v", err)
	}
}

func TestSensitive2FASkipsUsersWithoutTwoFactorAndAPIKeys(t *testing.T) {
	uuid, session := stepUpTestUser(t, "stepup-disabled", false)
	if err := VerifySensitiveSession(uuid, session, "127.0.0.1", "", false); err != nil {
		t.Fatalf("accounts without 2FA must not be asked for a code: %v", err)
	}

	uuid2, session2 := stepUpTestUser(t, "stepup-apikey", true)
	if err := VerifySensitiveSession(uuid2, session2, "127.0.0.1", "", true); err != nil {
		t.Fatalf("API key callers are exempt: %v", err)
	}
}
