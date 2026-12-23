package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeployPayloadParsesEnvironmentContent(t *testing.T) {
	const expected = "APP_KEY=base64:example\n"
	payload := []byte(`{"env_content":"APP_KEY=base64:example\n","composer_deploy_keys":["test-private-key"],"composer_deploy_key_repositories":["lteran9/BingAPI"]}`)

	var parsed deployPayload
	if err := json.Unmarshal(payload, &parsed); err != nil {
		t.Fatalf("failed to parse deploy payload: %v", err)
	}
	if parsed.EnvContent != expected {
		t.Fatalf("EnvContent = %q, want %q", parsed.EnvContent, expected)
	}
	if len(parsed.ComposerDeployKeys) != 1 || parsed.ComposerDeployKeys[0] != "test-private-key" {
		t.Fatalf("ComposerDeployKeys = %#v, want one configured key", parsed.ComposerDeployKeys)
	}
	if len(parsed.ComposerDeployKeyRepos) != 1 || parsed.ComposerDeployKeyRepos[0] != "lteran9/BingAPI" {
		t.Fatalf("ComposerDeployKeyRepos = %#v, want one repository mapping", parsed.ComposerDeployKeyRepos)
	}
}

func TestHandleIssueSSLExpandsExistingCertificateWhenCertbotRequiresIt(t *testing.T) {
	argsLog := writeFakeCertbot(t, `#!/bin/sh
printf '%s\n' "$*" >> "$CERTBOT_ARGS_LOG"
case " $* " in
  *" --expand "*)
    printf 'Certificate expanded\n'
    exit 0
    ;;
  *)
    printf 'You have an existing certificate that contains a portion of the domains you requested. You can set this with the --expand flag.\n' >&2
    exit 1
    ;;
esac
`)

	executor := NewExecutor(5*time.Second, DatabaseConfig{}, DatabaseConfig{})
	result := executor.handleIssueSSL(context.Background(), json.RawMessage(
		`{"domains":["example.com","www.example.com"],"email":"ops@example.com","webroot":"/tmp"}`,
	))
	if !result.Success {
		t.Fatalf("handleIssueSSL failed: %s", result.Error)
	}

	got, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read certbot args log: %v", err)
	}
	invocations := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(invocations) != 2 {
		t.Fatalf("certbot invocations = %d, want 2", len(invocations))
	}
	if strings.Contains(invocations[0], "--expand") {
		t.Fatal("initial certbot invocation unexpectedly used --expand")
	}
	if !strings.Contains(invocations[1], "--expand") {
		t.Fatal("retry certbot invocation did not use --expand")
	}
}

func TestHandleIssueSSLDoesNotExpandWhenInitialIssuanceSucceeds(t *testing.T) {
	argsLog := writeFakeCertbot(t, `#!/bin/sh
printf '%s\n' "$*" >> "$CERTBOT_ARGS_LOG"
printf 'Certificate issued\n'
`)

	executor := NewExecutor(5*time.Second, DatabaseConfig{}, DatabaseConfig{})
	result := executor.handleIssueSSL(context.Background(), json.RawMessage(
		`{"domains":["example.com","www.example.com"],"email":"ops@example.com","webroot":"/tmp"}`,
	))
	if !result.Success {
		t.Fatalf("handleIssueSSL failed: %s", result.Error)
	}

	got, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read certbot args log: %v", err)
	}
	invocations := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(invocations) != 1 {
		t.Fatalf("certbot invocations = %d, want 1", len(invocations))
	}
	if strings.Contains(invocations[0], "--expand") {
		t.Fatal("initial certificate issuance unexpectedly used --expand")
	}
}

func writeFakeCertbot(t *testing.T, script string) string {
	t.Helper()

	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatalf("create fake certbot directory: %v", err)
	}
	argsLog := filepath.Join(t.TempDir(), "certbot-args")
	if err := os.WriteFile(filepath.Join(binDir, "certbot"), []byte(script), 0700); err != nil {
		t.Fatalf("write fake certbot: %v", err)
	}

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CERTBOT_ARGS_LOG", argsLog)

	return argsLog
}

func TestSetReleaseDirectoryPermissions(t *testing.T) {
	releaseDir, err := os.MkdirTemp(t.TempDir(), "release-")
	if err != nil {
		t.Fatal(err)
	}

	if err := setReleaseDirectoryPermissions(releaseDir); err != nil {
		t.Fatalf("setReleaseDirectoryPermissions returned an error: %v", err)
	}

	info, err := os.Stat(releaseDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0755 {
		t.Fatalf("release directory permissions = %04o, want 0755", got)
	}
}

func TestTailLines(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		lines    int
		expected string
	}{
		{name: "empty", content: "", lines: 1, expected: "\n"},
		{name: "trailing newline", content: "one\ntwo\nthree\n", lines: 2, expected: "two\nthree\n"},
		{name: "no trailing newline", content: "one\ntwo\nthree", lines: 2, expected: "two\nthree\n"},
		{name: "blank last line", content: "one\n\n", lines: 1, expected: "\n"},
		{name: "fewer lines than requested", content: "one", lines: 100, expected: "one\n"},
		{name: "newline across block boundary", content: "one\n" + strings.Repeat("x", 32*1024), lines: 1, expected: strings.Repeat("x", 32*1024) + "\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "log")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if _, err := file.WriteString(tt.content); err != nil {
				t.Fatal(err)
			}

			got, err := tailLines(context.Background(), file, tt.lines)
			if err != nil {
				t.Fatalf("tailLines returned an error: %v", err)
			}
			if got != tt.expected {
				t.Fatalf("tailLines = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestTailLinesRespectsCancellation(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tailLines(ctx, file, 1); err != context.Canceled {
		t.Fatalf("tailLines error = %v, want %v", err, context.Canceled)
	}
}

func TestFindReleaseForRollbackUsesNewestMatchingRelease(t *testing.T) {
	releasesDir := t.TempDir()
	releaseHash := "0123456789ab"
	olderRelease := filepath.Join(releasesDir, releaseHash)
	newerRelease := filepath.Join(releasesDir, releaseHash+"-attempt")
	for _, path := range []string{olderRelease, newerRelease} {
		if err := os.Mkdir(path, 0755); err != nil {
			t.Fatal(err)
		}
	}

	olderTime := time.Unix(100, 0)
	newerTime := time.Unix(200, 0)
	if err := os.Chtimes(olderRelease, olderTime, olderTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newerRelease, newerTime, newerTime); err != nil {
		t.Fatal(err)
	}

	got, err := findReleaseForRollback(releasesDir, releaseHash)
	if err != nil {
		t.Fatalf("findReleaseForRollback returned an error: %v", err)
	}
	if got != newerRelease {
		t.Fatalf("findReleaseForRollback = %q, want %q", got, newerRelease)
	}
}
