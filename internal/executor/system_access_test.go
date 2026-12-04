package executor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAllowedSystemLogPath(t *testing.T) {
	tests := []struct {
		path  string
		allow bool
	}{
		{path: "/var/log/nginx/error.log", allow: true},
		{path: "/var/log/nginx/example.test.access.log", allow: true},
		{path: "/var/log/php8.4-fpm.log", allow: true},
		{path: "/var/log/php8.4-fpm/01a22992-2734-79ae-b0c9-2f2871a9c488.error.log", allow: true},
		{path: "/var/log/mysql/error.log", allow: true},
		{path: "/var/log/postgresql/postgresql-16-main.log", allow: true},
		{path: "/var/log/redis/redis-server.log", allow: true},
		{path: "/var/log/supervisor/supervisord.log", allow: true},
		{path: "/var/log/../etc/passwd", allow: false},
		{path: "/etc/passwd", allow: false},
		{path: "/var/log/nginx/../../etc/passwd.error.log", allow: false},
	}

	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			if got := allowedSystemLogPath(test.path); got != test.allow {
				t.Fatalf("allowedSystemLogPath(%q) = %t, want %t", test.path, got, test.allow)
			}
		})
	}
}

func TestAllowedServiceConfigPath(t *testing.T) {
	tests := []struct {
		serviceType string
		version     string
		path        string
		allow       bool
	}{
		{"php", "8.4", "/etc/php/8.4/fpm/php.ini", true},
		{"php", "8.4", "/etc/php/8.4/fpm/pool.d/www.conf", true},
		{"php", "8.4", "/etc/passwd", false},
		{"php", "../../etc", "/etc/php/8.4/fpm/php.ini", false},
		{"nginx", "", "/etc/nginx/nginx.conf", true},
		{"postgresql", "16", "/etc/postgresql/16/main/pg_hba.conf", true},
		{"redis", "", "/etc/redis/redis.conf", true},
		{"redis", "", "/etc/redis/other.conf", false},
	}

	for _, test := range tests {
		t.Run(test.serviceType+"/"+test.version+test.path, func(t *testing.T) {
			if got := allowedServiceConfigPath(test.serviceType, test.version, test.path); got != test.allow {
				t.Fatalf("allowedServiceConfigPath(%q, %q, %q) = %t, want %t", test.serviceType, test.version, test.path, got, test.allow)
			}
		})
	}
}

func TestWebAppPhpFpmPoolPath(t *testing.T) {
	path, err := webAppPhpFpmPoolPath("8.4", "01a22992-2734-79ae-b0c9-2f2871a9c488")
	if err != nil {
		t.Fatalf("webAppPhpFpmPoolPath returned an error: %v", err)
	}
	if want := "/etc/php/8.4/fpm/pool.d/01a22992-2734-79ae-b0c9-2f2871a9c488.conf"; path != want {
		t.Fatalf("webAppPhpFpmPoolPath = %q, want %q", path, want)
	}

	if _, err := webAppPhpFpmPoolPath("8.4", "../../etc/passwd"); err == nil {
		t.Fatal("webAppPhpFpmPoolPath accepted an invalid app ID")
	}
}

func TestFilterPhpFpmSettingsExcludesUnapprovedValues(t *testing.T) {
	configuration := "" +
		"php_admin_value[memory_limit] = 512M\n" +
		"php_admin_value[error_log] = /var/log/private.log\n" +
		"env[APP_KEY] = secret-value\n" +
		"php_admin_value[opcache.enable] = 1\n"

	got := filterPhpFpmSettings(configuration)
	want := "php_admin_value[memory_limit] = 512M\nphp_admin_value[opcache.enable] = 1\n"
	if got != want {
		t.Fatalf("filterPhpFpmSettings() = %q, want %q", got, want)
	}
}

func TestSystemHandlersRejectUnapprovedPaths(t *testing.T) {
	executor := &Executor{}
	assertRejected := func(name string, run func() (bool, string), want string) {
		t.Helper()
		success, err := run()
		if success || !strings.Contains(err, want) {
			t.Errorf("%s result = success %t, error %q; want rejection containing %q", name, success, err, want)
		}
	}

	assertRejected("tail system log", func() (bool, string) {
		result := executor.handleTailSystemLog(context.Background(), json.RawMessage(`{"path":"/etc/passwd"}`))
		return result.Success, result.Error
	}, "system log path is not allowed")
	assertRejected("clear system log", func() (bool, string) {
		result := executor.handleClearSystemLog(context.Background(), json.RawMessage(`{"path":"/etc/passwd"}`))
		return result.Success, result.Error
	}, "system log path is not allowed")
	assertRejected("read service config", func() (bool, string) {
		result := executor.handleReadServiceConfig(context.Background(), json.RawMessage(`{"service_type":"php","version":"8.4","path":"/etc/passwd"}`))
		return result.Success, result.Error
	}, "service config path is not allowed")
	assertRejected("write service config", func() (bool, string) {
		result := executor.handleWriteServiceConfig(context.Background(), json.RawMessage(`{"service_type":"php","version":"8.4","path":"/etc/passwd","content":"not allowed"}`))
		return result.Success, result.Error
	}, "service config path is not allowed")
	assertRejected("read PHP-FPM settings", func() (bool, string) {
		result := executor.handleReadWebAppPhpFpmSettings(context.Background(), json.RawMessage(`{"web_app_id":"../../etc/passwd","php_version":"8.4"}`))
		return result.Success, result.Error
	}, "invalid web app ID")
}
