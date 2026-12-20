package accounts

import (
	"testing"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
)

// TestMain（共享内存 SQLite）定义在 accounts_test.go 中。

// resetAccountsState clears users and sessions so each test starts clean.
func resetAccountsState(t *testing.T) {
	t.Helper()
	clear := func() {
		ResetAllSecurityRateLimits()
		RevokeAllStepUps()
		db := dbcore.GetDBInstance()
		if err := db.Where("1 = 1").Delete(&models.User{}).Error; err != nil {
			t.Fatalf("clear users: %v", err)
		}
		if err := db.Where("1 = 1").Delete(&models.Session{}).Error; err != nil {
			t.Fatalf("clear sessions: %v", err)
		}
		if err := db.Where("1 = 1").Delete(&models.TwoFactorRecoveryCode{}).Error; err != nil {
			t.Fatalf("clear recovery codes: %v", err)
		}
		if err := db.Where("1 = 1").Delete(&models.APIKey{}).Error; err != nil {
			t.Fatalf("clear api keys: %v", err)
		}
	}
	clear()
	t.Cleanup(clear)
}

// countSessions returns how many session rows match the query.
func countSessions(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	var count int64
	if err := dbcore.GetDBInstance().Model(&models.Session{}).Where(query, args...).Count(&count).Error; err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	return count
}
