package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestInstalledMySQLWithMissingCredentialsIsRepaired(t *testing.T) {
	executor, credentialDir, sqlLog := newFakeMySQLExecutor(t)
	if err := os.WriteFile(filepath.Join(credentialDir, ".mysql8_root"), []byte("root-secret"), 0600); err != nil {
		t.Fatal("write root credential")
	}

	result := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"version":"8.0.46"}`))
	if !result.Success {
		t.Fatalf("provisioning failed: %s", result.Error)
	}
	if _, err := os.Stat(filepath.Join(credentialDir, ".mysql8_sitekit")); err != nil {
		t.Fatal("sitekit credential was not created")
	}
	if strings.TrimSpace(readTestFile(t, sqlLog)) == "" {
		t.Fatal("installed server was not repaired")
	}
}

func TestMySQLRepairHonorsStartsDisabled(t *testing.T) {
	executor, credentialDir, _ := newFakeMySQLExecutor(t)
	if err := os.WriteFile(filepath.Join(credentialDir, ".mysql8_root"), []byte("root-secret"), 0600); err != nil {
		t.Fatal("write root credential")
	}
	t.Setenv("MYSQL_TEST_MARIADB_INACTIVE", "1")

	result := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"force":true,"starts_disabled":true}`))
	if !result.Success {
		t.Fatalf("forced repair failed: %s", result.Error)
	}
	systemctlLog := readTestFile(t, filepath.Join(filepath.Dir(credentialDir), "systemctl.log"))
	for _, command := range []string{"stop mysql", "disable mysql"} {
		if !strings.Contains(systemctlLog, command) {
			t.Fatalf("service state command %q was not executed: %s", command, systemctlLog)
		}
	}
}

func TestForcedMySQLRepairDoesNotChangeFilesWhenRootAuthFails(t *testing.T) {
	executor, credentialDir, sqlLog := newFakeMySQLExecutor(t)
	rootPath := filepath.Join(credentialDir, ".mysql8_root")
	sitekitPath := filepath.Join(credentialDir, ".mysql8_sitekit")
	if err := os.WriteFile(rootPath, []byte("saved-root"), 0600); err != nil {
		t.Fatal("write root credential")
	}
	if err := os.WriteFile(sitekitPath, []byte("existing-sitekit"), 0600); err != nil {
		t.Fatal("write sitekit credential")
	}
	configBefore, err := os.ReadFile(executor.agentConfigPath)
	if err != nil {
		t.Fatal("read initial config")
	}
	t.Setenv("MYSQL_TEST_REJECT_ROOT", "1")
	t.Setenv("MYSQL_TEST_REJECT_SOCKET", "1")

	result := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"force":true}`))
	if result.Success {
		t.Fatal("repair succeeded without root authentication")
	}
	if !strings.Contains(result.Error, "unable to authenticate as MySQL root") {
		t.Fatal("repair did not report the root authentication failure")
	}
	if got := readTestFile(t, rootPath); got != "saved-root" {
		t.Fatal("root credential changed after failed authentication")
	}
	if got := readTestFile(t, sitekitPath); got != "existing-sitekit" {
		t.Fatal("sitekit credential changed after failed authentication")
	}
	configAfter, err := os.ReadFile(executor.agentConfigPath)
	if err != nil || string(configAfter) != string(configBefore) {
		t.Fatal("agent config changed after failed authentication")
	}
	if strings.TrimSpace(readTestFile(t, sqlLog)) != "" {
		t.Fatal("repair modified the database before authenticating root")
	}
}

func TestFailedMySQLGrantPreservesExistingSitekitCredential(t *testing.T) {
	executor, credentialDir, sqlLog := newFakeMySQLExecutor(t)
	rootPath := filepath.Join(credentialDir, ".mysql8_root")
	sitekitPath := filepath.Join(credentialDir, ".mysql8_sitekit")
	if err := os.WriteFile(rootPath, []byte("saved-root"), 0600); err != nil {
		t.Fatal("write root credential")
	}
	if err := os.WriteFile(sitekitPath, []byte("existing-sitekit"), 0600); err != nil {
		t.Fatal("write sitekit credential")
	}
	configBefore, err := os.ReadFile(executor.agentConfigPath)
	if err != nil {
		t.Fatal("read initial config")
	}
	t.Setenv("MYSQL_TEST_FAIL_GRANT", "1")

	result := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"force":true}`))
	if result.Success {
		t.Fatal("repair succeeded after a grant failed")
	}
	if got := readTestFile(t, sitekitPath); got != "existing-sitekit" {
		t.Fatal("sitekit credential changed after failed grant")
	}
	configAfter, err := os.ReadFile(executor.agentConfigPath)
	if err != nil || string(configAfter) != string(configBefore) {
		t.Fatal("agent config changed after failed grant")
	}
	sql := readTestFile(t, sqlLog)
	if strings.Contains(sql, "REVOKE ALL PRIVILEGES") {
		t.Fatal("failed grant revoked existing sitekit privileges")
	}
}

func TestSuccessfulForcedMySQLRepairIsNonDestructiveAndSecure(t *testing.T) {
	executor, credentialDir, sqlLog := newFakeMySQLExecutor(t)
	rootPath := filepath.Join(credentialDir, ".mysql8_root")
	sitekitPath := filepath.Join(credentialDir, ".mysql8_sitekit")
	if err := os.WriteFile(rootPath, []byte("saved-root"), 0600); err != nil {
		t.Fatal("write root credential")
	}
	if err := os.WriteFile(sitekitPath, []byte("old-sitekit"), 0600); err != nil {
		t.Fatal("write sitekit credential")
	}

	result := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"force":true}`))
	if !result.Success {
		t.Fatalf("forced repair failed: %s", result.Error)
	}
	newPassword := readTestFile(t, sitekitPath)
	if newPassword == "old-sitekit" || len(newPassword) != 64 {
		t.Fatal("sitekit credential was not regenerated")
	}
	if got := readTestFile(t, rootPath); got != "saved-root" {
		t.Fatal("working root credential was changed")
	}
	if !strings.Contains(readTestFile(t, executor.agentConfigPath), "password: "+newPassword) {
		t.Fatal("agent config does not contain the repaired MySQL credential")
	}
	if strings.Contains(result.Output+result.Error, newPassword) || strings.Contains(result.Output+result.Error, "saved-root") {
		t.Fatal("provisioning result exposed a database password")
	}

	sql := readTestFile(t, sqlLog)
	for _, expected := range []string{
		"IDENTIFIED WITH caching_sha2_password",
		"GRANT " + mysqlAdminPrivileges + " ON *.*",
		"GRANT " + mysqlDatabasePrivileges + " ON *.*",
	} {
		if !strings.Contains(sql, expected) {
			t.Fatalf("repair SQL is missing required statement: %s", expected)
		}
	}
	if strings.Contains(sql, "REVOKE ALL PRIVILEGES") {
		t.Fatal("repair SQL revoked existing sitekit privileges")
	}
	for _, forbidden := range []string{"GRANT ALL PRIVILEGES", "DROP DATABASE", "DELETE FROM mysql.user", "ALTER USER 'root'"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("repair SQL contains a destructive or over-privileged operation: %s", forbidden)
		}
	}
	if strings.Count(strings.TrimSpace(sql), "\n") != 3 {
		t.Fatal("not all four account SQL commands were executed separately")
	}
	assertSecretFileMode(t, sitekitPath)
	assertSecretFileMode(t, executor.agentConfigPath)
}

func TestMySQLRepairRetriesWhenConfigPersistencePreviouslyFailed(t *testing.T) {
	executor, credentialDir, _ := newFakeMySQLExecutor(t)
	if err := os.WriteFile(filepath.Join(credentialDir, ".mysql8_root"), []byte("root-secret"), 0600); err != nil {
		t.Fatal("write root credential")
	}
	if err := os.Remove(executor.agentConfigPath); err != nil {
		t.Fatal("remove agent config")
	}
	if err := os.Mkdir(executor.agentConfigPath, 0700); err != nil {
		t.Fatal("block agent config persistence")
	}

	failedResult := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"force":true}`))
	if failedResult.Success {
		t.Fatal("repair succeeded when agent config could not be updated")
	}
	pendingRepairPath := filepath.Join(credentialDir, ".mysql8_repair_pending")
	if _, err := os.Stat(pendingRepairPath); err != nil {
		t.Fatal("failed repair was not marked as pending")
	}
	if _, err := os.Stat(filepath.Join(credentialDir, ".mysql8_sitekit")); err != nil {
		t.Fatal("database credential was not persisted before config failure")
	}

	if err := os.Remove(executor.agentConfigPath); err != nil {
		t.Fatal("remove blocking directory")
	}
	config := "agent_token: test-token\nsaas_url: https://example.test\nmysql:\n  host: localhost\n  port: 3306\n  user: sitekit\n  password: stale-config-password\n"
	if err := os.WriteFile(executor.agentConfigPath, []byte(config), 0600); err != nil {
		t.Fatal("restore agent config")
	}
	retryResult := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{}`))
	if !retryResult.Success {
		t.Fatalf("pending repair was not retried: %s", retryResult.Error)
	}
	if _, err := os.Stat(pendingRepairPath); !os.IsNotExist(err) {
		t.Fatal("successful retry did not clear the pending marker")
	}
	if !strings.Contains(readTestFile(t, executor.agentConfigPath), "password: "+readTestFile(t, filepath.Join(credentialDir, ".mysql8_sitekit"))) {
		t.Fatal("successful retry did not synchronize the agent config")
	}
}

func TestMySQLConnectionAfterRepairUsesMySQL8Credentials(t *testing.T) {
	executor, credentialDir, _ := newFakeMySQLExecutor(t)
	if err := os.WriteFile(filepath.Join(credentialDir, ".mysql8_root"), []byte("root-secret"), 0600); err != nil {
		t.Fatal("write root credential")
	}
	if err := os.WriteFile(filepath.Join(credentialDir, ".mysql_sitekit"), []byte("stale-mariadb-password"), 0600); err != nil {
		t.Fatal("write generic credential")
	}
	result := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"force":true}`))
	if !result.Success {
		t.Fatalf("forced repair failed: %s", result.Error)
	}

	newPassword := readTestFile(t, filepath.Join(credentialDir, ".mysql8_sitekit"))
	t.Setenv("MYSQL_TEST_EXPECTED_PASSWORD", newPassword)
	connectionResult := executor.handleTestDatabaseConnection(
		context.Background(),
		json.RawMessage(`{"service_type":"mysql"}`),
	)
	if !connectionResult.Success {
		t.Fatalf("MySQL connection test failed after repair: %s", connectionResult.Error)
	}
}

func TestMySQLRepairUsesVerifiedSocketAuthenticationAsFallback(t *testing.T) {
	executor, credentialDir, sqlLog := newFakeMySQLExecutor(t)
	rootPath := filepath.Join(credentialDir, ".mysql8_root")
	if err := os.WriteFile(rootPath, []byte("stale-root"), 0600); err != nil {
		t.Fatal("write root credential")
	}
	t.Setenv("MYSQL_TEST_REJECT_ROOT", "1")

	result := executor.handleProvisionMySQL(context.Background(), json.RawMessage(`{"force":true}`))
	if !result.Success {
		t.Fatalf("socket-auth repair failed: %s", result.Error)
	}
	if readTestFile(t, rootPath) != "stale-root" {
		t.Fatal("socket-auth repair deleted or changed the saved root credential")
	}
	if strings.TrimSpace(readTestFile(t, sqlLog)) == "" {
		t.Fatal("socket authentication was not verified before repair")
	}
}

func TestMySQLCredentialSelectionIsEngineAware(t *testing.T) {
	executor, credentialDir, _ := newFakeMySQLExecutor(t)
	if err := os.WriteFile(filepath.Join(credentialDir, ".mysql_sitekit"), []byte("mariadb-password"), 0600); err != nil {
		t.Fatal("write MariaDB credential")
	}
	executor.mysqlConfig.User = "sitekit"
	executor.mysqlConfig.Password = "stale-mariadb-password"
	if user, password := executor.mysqlCredentialsForEngine("mysql"); user != "" || password != "" {
		t.Fatal("MySQL fell back to the shared config credentials")
	}
	if err := os.WriteFile(filepath.Join(credentialDir, ".mysql8_sitekit"), []byte("mysql8-password"), 0600); err != nil {
		t.Fatal("write MySQL credential")
	}
	if user, password := executor.mysqlCredentialsForEngine("mysql"); user != "sitekit" || password != "mysql8-password" {
		t.Fatal("MySQL selected generic MariaDB credentials")
	}
	if user, password := executor.mysqlCredentialsForEngine("mariadb"); user != "sitekit" || password != "mariadb-password" {
		t.Fatal("MariaDB credential selection changed")
	}
}

func newFakeMySQLExecutor(t *testing.T) (*Executor, string, string) {
	t.Helper()
	root := t.TempDir()
	credentialDir := filepath.Join(root, "config")
	if err := os.MkdirAll(credentialDir, 0700); err != nil {
		t.Fatal("create credential directory")
	}
	configPath := filepath.Join(root, "agent.yaml")
	config := "agent_token: test-token\nsaas_url: https://example.test\nmysql:\n  host: localhost\n  port: 3306\n  user: sitekit\n  password: stale-config-password\n"
	if err := os.WriteFile(configPath, []byte(config), 0644); err != nil {
		t.Fatal("create agent config")
	}

	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatal("create fake command directory")
	}
	fakeMySQL := `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'mysql Ver 8.0.46\n'
  exit 0
fi
defaults=""
: >> "$MYSQL_TEST_SQL_LOG"
for arg in "$@"; do
  case "$arg" in
    --defaults-extra-file=*) defaults="${arg#*=}" ;;
  esac
done
query=$(cat)
if [ "${MYSQL_TEST_FAIL_GRANT:-}" = "1" ] && printf '%s' "$query" | grep -q 'WITH GRANT OPTION'; then
  exit 1
fi
if [ -n "$defaults" ]; then
  if grep -q '^user="root"$' "$defaults" && [ "${MYSQL_TEST_REJECT_ROOT:-}" = "1" ]; then
    exit 1
  fi
  if grep -q '^user="sitekit"$' "$defaults" && printf '%s' "$query" | grep -q 'Connection OK'; then
    grep -Fq "password=\"${MYSQL_TEST_EXPECTED_PASSWORD:-}\"" "$defaults" || exit 1
  fi
else
  if [ "${MYSQL_TEST_REJECT_SOCKET:-}" = "1" ]; then
    exit 1
  fi
fi
case "$query" in
  *"SELECT 1;"*) printf '1\n' ;;
  *"Connection OK"*) printf 'Connection OK\n' ;;
  *) printf '%s\n' "$query" >> "$MYSQL_TEST_SQL_LOG" ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(binDir, "mysql"), []byte(fakeMySQL), 0700); err != nil {
		t.Fatal("write fake mysql client")
	}
	fakeSystemctl := `#!/bin/sh
printf '%s\n' "$*" >> "$MYSQL_TEST_SYSTEMCTL_LOG"
if [ "$1" = "is-active" ]; then
  if [ "$2" = "mariadb" ] && [ "${MYSQL_TEST_MARIADB_INACTIVE:-}" = "1" ]; then
    printf 'inactive\n'
  else
    printf 'active\n'
  fi
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(fakeSystemctl), 0700); err != nil {
		t.Fatal("write fake systemctl")
	}
	mysqlBinaryPath := filepath.Join(root, "usr-bin", "mysql")
	if err := os.MkdirAll(filepath.Dir(mysqlBinaryPath), 0700); err != nil {
		t.Fatal("create fake installed binary directory")
	}
	if err := os.WriteFile(mysqlBinaryPath, []byte("installed"), 0700); err != nil {
		t.Fatal("create installed MySQL marker")
	}

	logPath := filepath.Join(root, "sql.log")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MYSQL_TEST_SQL_LOG", logPath)
	t.Setenv("MYSQL_TEST_SYSTEMCTL_LOG", filepath.Join(root, "systemctl.log"))
	executor := NewExecutor(time.Second, DatabaseConfig{User: "sitekit", Password: "stale-config-password"}, DatabaseConfig{})
	executor.mysqlBinaryPath = mysqlBinaryPath
	executor.mysqlCredentialDir = credentialDir
	executor.agentConfigPath = configPath
	return executor, credentialDir, logPath
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("read test file")
	}
	return string(data)
}

func assertSecretFileMode(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal("stat secret file")
	}
	if info.Mode().Perm() != 0600 {
		t.Fatal("secret file mode is not 0600")
	}
	if os.Geteuid() == 0 && info.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("secret file is not root-owned")
	}
}
