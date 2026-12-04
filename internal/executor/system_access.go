package executor

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	phpVersionPattern      = regexp.MustCompile(`^8\.[1-5]$`)
	postgresVersionPattern = regexp.MustCompile(`^[0-9]{1,2}$`)
	webAppIDPattern        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	systemLogPatterns      = []*regexp.Regexp{
		regexp.MustCompile(`^/var/log/nginx/(?:access|error)\.log$`),
		regexp.MustCompile(`^/var/log/nginx/[A-Za-z0-9][A-Za-z0-9._-]*\.(?:access|error)\.log$`),
		regexp.MustCompile(`^/var/log/php[0-9]+\.[0-9]+-fpm\.log$`),
		regexp.MustCompile(`^/var/log/php[0-9]+\.[0-9]+-fpm/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.error\.log$`),
		regexp.MustCompile(`^/var/log/mysql/error\.log$`),
		regexp.MustCompile(`^/var/log/postgresql/postgresql-[0-9]{1,2}-main\.log$`),
		regexp.MustCompile(`^/var/log/redis/redis-server\.log$`),
		regexp.MustCompile(`^/var/log/supervisor/supervisord\.log$`),
	}
	phpPoolSettingPattern = regexp.MustCompile(`^[ \t]*php_admin_value\[([^\]]+)\][ \t]*=[ \t]*(.*?)[ \t]*\r?$`)
	phpPoolSettingKeys    = []string{
		"memory_limit",
		"upload_max_filesize",
		"post_max_size",
		"max_execution_time",
		"max_input_time",
		"max_input_vars",
		"opcache.enable",
	}
)

func allowedSystemLogPath(path string) bool {
	for _, pattern := range systemLogPatterns {
		if pattern.MatchString(path) {
			return true
		}
	}

	return false
}

func allowedServiceConfigPath(serviceType, version, path string) bool {
	allowedPaths := map[string]map[string]struct{}{
		"nginx": {
			"/etc/nginx/nginx.conf": {},
		},
		"mysql": {
			"/etc/mysql/mariadb.conf.d/50-server.cnf": {},
		},
		"mariadb": {
			"/etc/mysql/mariadb.conf.d/50-server.cnf": {},
		},
		"redis": {
			"/etc/redis/redis.conf": {},
		},
		"memcached": {
			"/etc/memcached.conf": {},
		},
		"supervisor": {
			"/etc/supervisor/supervisord.conf": {},
		},
	}

	switch serviceType {
	case "php":
		if !phpVersionPattern.MatchString(version) {
			return false
		}
		allowedPaths[serviceType] = map[string]struct{}{
			filepath.Join("/etc/php", version, "fpm/php-fpm.conf"):    {},
			filepath.Join("/etc/php", version, "fpm/php.ini"):         {},
			filepath.Join("/etc/php", version, "fpm/pool.d/www.conf"): {},
		}
	case "postgresql":
		if !postgresVersionPattern.MatchString(version) {
			return false
		}
		allowedPaths[serviceType] = map[string]struct{}{
			filepath.Join("/etc/postgresql", version, "main/postgresql.conf"): {},
			filepath.Join("/etc/postgresql", version, "main/pg_hba.conf"):     {},
		}
	}

	_, allowed := allowedPaths[serviceType][path]
	return allowed
}

func webAppPhpFpmPoolPath(version, webAppID string) (string, error) {
	if !phpVersionPattern.MatchString(version) {
		return "", fmt.Errorf("unsupported PHP version %q", version)
	}
	if !webAppIDPattern.MatchString(webAppID) {
		return "", fmt.Errorf("invalid web app ID")
	}

	return filepath.Join("/etc/php", version, "fpm", "pool.d", webAppID+".conf"), nil
}

func filterPhpFpmSettings(configuration string) string {
	allowed := make(map[string]struct{}, len(phpPoolSettingKeys))
	for _, key := range phpPoolSettingKeys {
		allowed[key] = struct{}{}
	}

	values := make(map[string]string, len(phpPoolSettingKeys))
	for _, line := range strings.Split(configuration, "\n") {
		match := phpPoolSettingPattern.FindStringSubmatch(line)
		if len(match) != 3 {
			continue
		}
		if _, ok := allowed[match[1]]; ok {
			values[match[1]] = strings.TrimSpace(match[2])
		}
	}

	var output strings.Builder
	for _, key := range phpPoolSettingKeys {
		if value, ok := values[key]; ok {
			fmt.Fprintf(&output, "php_admin_value[%s] = %s\n", key, value)
		}
	}

	return output.String()
}

func openRestrictedSystemPath(rootPath, path string) (*os.Root, string, error) {
	root, realRoot, err := openRoot(rootPath)
	if err != nil {
		return nil, "", err
	}

	relative, err := relativeToRoot(realRoot, path)
	if err != nil {
		root.Close()
		return nil, "", err
	}

	return root, relative, nil
}

func readRestrictedSystemFile(rootPath, path string) (string, error) {
	root, relative, err := openRestrictedSystemPath(rootPath, path)
	if err != nil {
		return "", err
	}
	defer root.Close()

	file, err := openRegularFile(func() (*os.File, error) {
		return root.Open(relative)
	})
	if err != nil {
		return "", err
	}
	defer file.Close()

	const maxBytes = 1024 * 1024
	content, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return "", err
	}
	if len(content) > maxBytes {
		return "", fmt.Errorf("file too large (max: %d bytes)", maxBytes)
	}

	return string(content), nil
}
