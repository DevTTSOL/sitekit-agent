package executor

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/avansaber/sitekit-agent/internal/comm"
	"github.com/rs/zerolog/log"
	"go.yaml.in/yaml/v3"
)

// Provisioning handlers for software installation
// Each handler is idempotent - safe to retry

// handleProvisionSystem handles system updates and security configuration
func (e *Executor) handleProvisionSystem(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID   int64    `json:"step_id"`
		Includes []string `json:"includes"` // apt_update, fail2ban, ufw
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return comm.JobResult{Success: false, Error: err.Error()}
	}

	log.Info().Int64("step_id", p.StepID).Msg("Provisioning system")
	var output strings.Builder

	// Update package lists
	output.WriteString("=== Updating package lists ===\n")
	updateOut, _, updateErr := e.RunCommandWithExitCode(ctx, "apt-get", "update", "-qq")
	output.WriteString(updateOut)
	if updateErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to update package lists: " + updateErr.Error()}
	}

	// Install basic tools
	output.WriteString("\n=== Installing base tools ===\n")
	basePackages := []string{"git", "unzip", "zip", "acl", "software-properties-common", "gnupg2"}
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", append([]string{"install", "-y", "-qq"}, basePackages...)...)
	output.WriteString(installOut)
	if installErr != nil {
		log.Warn().Err(installErr).Msg("Some base packages may have failed")
	}

	// Install and configure fail2ban
	output.WriteString("\n=== Installing fail2ban ===\n")
	f2bOut, _, f2bErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "fail2ban")
	output.WriteString(f2bOut)
	if f2bErr == nil {
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "fail2ban")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "fail2ban")
		output.WriteString("fail2ban enabled and started\n")
	}

	// Configure UFW firewall
	output.WriteString("\n=== Configuring firewall ===\n")
	ufwOut, _, ufwErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "ufw")
	output.WriteString(ufwOut)
	if ufwErr == nil {
		e.RunCommandWithExitCode(ctx, "ufw", "default", "deny", "incoming")
		e.RunCommandWithExitCode(ctx, "ufw", "default", "allow", "outgoing")
		e.RunCommandWithExitCode(ctx, "ufw", "allow", "ssh")
		e.RunCommandWithExitCode(ctx, "ufw", "allow", "http")
		e.RunCommandWithExitCode(ctx, "ufw", "allow", "https")
		e.RunCommandWithExitCode(ctx, "ufw", "--force", "enable")
		output.WriteString("UFW firewall configured (SSH, HTTP, HTTPS allowed)\n")
	}

	// Configure automatic security updates
	output.WriteString("\n=== Configuring automatic security updates ===\n")
	e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "unattended-upgrades", "apt-listchanges")

	autoUpgradesConf := `APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
`
	if err := os.WriteFile("/etc/apt/apt.conf.d/20auto-upgrades", []byte(autoUpgradesConf), 0644); err != nil {
		output.WriteString(fmt.Sprintf("Warning: failed to configure auto-upgrades: %v\n", err))
	}
	e.RunCommandWithExitCode(ctx, "systemctl", "enable", "unattended-upgrades")
	output.WriteString("Automatic security updates configured\n")

	// Install Certbot for SSL certificates (with both nginx and apache plugins)
	output.WriteString("\n=== Installing Certbot for SSL ===\n")
	certbotOut, _, certbotErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "certbot", "python3-certbot-nginx", "python3-certbot-apache")
	output.WriteString(certbotOut)
	if certbotErr != nil {
		output.WriteString(fmt.Sprintf("Warning: failed to install certbot: %v\n", certbotErr))
	} else {
		output.WriteString("Certbot installed (SSL certificates ready)\n")
	}

	// Install Node.js and npm (LTS version)
	output.WriteString("\n=== Installing Node.js and npm ===\n")
	if _, err := os.Stat("/usr/bin/node"); os.IsNotExist(err) {
		// Use the distribution's signed package repository.
		nodeOut, _, nodeErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "nodejs", "npm")
		output.WriteString(nodeOut)
		if nodeErr != nil {
			output.WriteString(fmt.Sprintf("Warning: failed to install Node.js: %v\n", nodeErr))
		} else {
			nodeVersion, _, _ := e.RunCommandWithExitCode(ctx, "node", "-v")
			npmVersion, _, _ := e.RunCommandWithExitCode(ctx, "npm", "-v")
			output.WriteString(fmt.Sprintf("Node.js %s and npm %s installed\n", strings.TrimSpace(nodeVersion), strings.TrimSpace(npmVersion)))
		}
	} else {
		nodeVersion, _, _ := e.RunCommandWithExitCode(ctx, "node", "-v")
		output.WriteString(fmt.Sprintf("Node.js already installed: %s\n", strings.TrimSpace(nodeVersion)))
	}

	output.WriteString("\n=== Enabling project package managers ===\n")
	if _, _, err := e.RunCommandWithExitCode(ctx, "corepack", "enable"); err != nil {
		output.WriteString("Warning: Corepack is unavailable; projects must provide their own package manager\n")
	} else {
		output.WriteString("Corepack enabled for project-pinned Yarn and pnpm versions\n")
	}

	output.WriteString("\n=== Installing WP-CLI ===\n")
	if _, _, err := e.RunCommandWithExitCode(ctx, "wp", "--version", "--allow-root"); err != nil {
		wpOut, _, wpErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "wp-cli")
		output.WriteString(wpOut)
		if wpErr != nil {
			output.WriteString(fmt.Sprintf("Warning: failed to install WP-CLI from the signed package repository: %v\n", wpErr))
		}
		if _, _, err := e.RunCommandWithExitCode(ctx, "wp", "--version", "--allow-root"); err == nil {
			wpVersion, _, _ := e.RunCommandWithExitCode(ctx, "wp", "--version", "--allow-root")
			output.WriteString(fmt.Sprintf("WP-CLI %s installed\n", strings.TrimSpace(wpVersion)))
		} else {
			output.WriteString("Warning: failed to install WP-CLI\n")
		}
	} else {
		wpVersion, _, _ := e.RunCommandWithExitCode(ctx, "wp", "--version", "--allow-root")
		output.WriteString(fmt.Sprintf("WP-CLI already installed: %s\n", strings.TrimSpace(wpVersion)))
	}

	// Create swap if needed (size based on available RAM)
	output.WriteString("\n=== Configuring swap ===\n")
	if _, err := os.Stat("/swapfile"); os.IsNotExist(err) {
		// Calculate swap size based on RAM
		// RAM <= 2GB: swap = RAM, RAM 2-8GB: swap = RAM/2, RAM > 8GB: swap = 4GB
		swapSize := "1G" // default fallback
		memOut, _, _ := e.RunCommandWithExitCode(ctx, "free", "-m")
		for _, line := range strings.Split(memOut, "\n") {
			if strings.HasPrefix(line, "Mem:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					var totalMB int
					fmt.Sscanf(fields[1], "%d", &totalMB)
					if totalMB <= 2048 {
						// RAM <= 2GB: swap = RAM
						swapSize = fmt.Sprintf("%dM", totalMB)
					} else if totalMB <= 8192 {
						// RAM 2-8GB: swap = RAM/2
						swapSize = fmt.Sprintf("%dM", totalMB/2)
					} else {
						// RAM > 8GB: swap = 4GB max
						swapSize = "4G"
					}
					output.WriteString(fmt.Sprintf("Detected %dMB RAM, creating %s swap\n", totalMB, swapSize))
				}
				break
			}
		}

		// Create swap file (use dd as fallback if fallocate fails on some filesystems)
		_, exitCode, _ := e.RunCommandWithExitCode(ctx, "fallocate", "-l", swapSize, "/swapfile")
		if exitCode != 0 {
			// Fallback to dd for filesystems that don't support fallocate
			e.RunCommandWithExitCode(ctx, "dd", "if=/dev/zero", "of=/swapfile", "bs=1M", "count=1024", "status=none")
		}
		e.RunCommandWithExitCode(ctx, "chmod", "600", "/swapfile")
		e.RunCommandWithExitCode(ctx, "mkswap", "/swapfile")
		_, swapExitCode, _ := e.RunCommandWithExitCode(ctx, "swapon", "/swapfile")

		if swapExitCode == 0 {
			// Add to fstab if not already present
			fstabContent, _ := os.ReadFile("/etc/fstab")
			if !strings.Contains(string(fstabContent), "/swapfile") {
				f, err := os.OpenFile("/etc/fstab", os.O_APPEND|os.O_WRONLY, 0644)
				if err == nil {
					f.WriteString("/swapfile none swap sw 0 0\n")
					f.Close()
				} else {
					output.WriteString(fmt.Sprintf("Warning: failed to update fstab: %v\n", err))
				}
			}
			output.WriteString(fmt.Sprintf("%s swap file created and activated\n", swapSize))
		} else {
			output.WriteString("Warning: failed to activate swap file\n")
		}
	} else {
		output.WriteString("Swap already exists\n")
	}

	output.WriteString("\n=== System provisioning complete ===\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionNginx installs and configures Nginx
func (e *Executor) handleProvisionNginx(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID int64 `json:"step_id"`
	}
	json.Unmarshal(payload, &p)

	log.Info().Int64("step_id", p.StepID).Msg("Provisioning Nginx")
	var output strings.Builder

	// Check if properly installed (binary AND config must exist)
	binaryExists := false
	configExists := false

	if _, err := os.Stat("/usr/sbin/nginx"); err == nil {
		binaryExists = true
	}
	if _, err := os.Stat("/etc/nginx/nginx.conf"); err == nil {
		configExists = true
	}

	if binaryExists && configExists {
		output.WriteString("Nginx is already installed\n")
		// Ensure it's running
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "nginx")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "nginx")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// If binary exists but config doesn't, reinstall
	if binaryExists && !configExists {
		output.WriteString("Nginx binary exists but config missing, reinstalling...\n")
		e.RunCommandWithExitCode(ctx, "apt-get", "purge", "-y", "nginx", "nginx-common")
		e.RunCommandWithExitCode(ctx, "rm", "-rf", "/etc/nginx")
	}

	output.WriteString("=== Installing Nginx ===\n")
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "nginx")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Nginx: " + installErr.Error()}
	}

	// Enable and start
	e.RunCommandWithExitCode(ctx, "systemctl", "enable", "nginx")
	e.RunCommandWithExitCode(ctx, "systemctl", "start", "nginx")

	// Create directories
	os.MkdirAll("/var/www", 0755)

	// Remove default site
	os.Remove("/etc/nginx/sites-enabled/default")

	// Add security configuration
	securityConf := `# Security headers
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;

# Hide Nginx version
server_tokens off;

# Limit request size
client_max_body_size 64M;
`
	if err := os.WriteFile("/etc/nginx/conf.d/security.conf", []byte(securityConf), 0644); err != nil {
		output.WriteString(fmt.Sprintf("Warning: failed to write nginx security config: %v\n", err))
	}
	e.RunCommandWithExitCode(ctx, "systemctl", "reload", "nginx")

	output.WriteString("Nginx installed and configured\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionApache installs and configures Apache
func (e *Executor) handleProvisionApache(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID int64 `json:"step_id"`
	}
	json.Unmarshal(payload, &p)

	log.Info().Int64("step_id", p.StepID).Msg("Provisioning Apache")
	var output strings.Builder

	// Check if properly installed (binary AND config directory must exist)
	binaryExists := false
	configExists := false

	if _, err := os.Stat("/usr/sbin/apache2"); err == nil {
		binaryExists = true
	}
	if _, err := os.Stat("/etc/apache2/apache2.conf"); err == nil {
		configExists = true
	}

	if binaryExists && configExists {
		output.WriteString("Apache is already installed\n")
		// Apache is disabled by default - user must start manually
		e.RunCommandWithExitCode(ctx, "systemctl", "disable", "apache2")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// If binary exists but config doesn't, reinstall
	if binaryExists && !configExists {
		output.WriteString("Apache binary exists but config missing, reinstalling...\n")
		e.RunCommandWithExitCode(ctx, "apt-get", "purge", "-y", "apache2", "apache2-bin", "apache2-utils", "libapache2-mod-fcgid")
		e.RunCommandWithExitCode(ctx, "rm", "-rf", "/etc/apache2")
	}

	output.WriteString("=== Installing Apache ===\n")
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "apache2", "libapache2-mod-fcgid")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Apache: " + installErr.Error()}
	}

	// Enable required modules
	e.RunCommandWithExitCode(ctx, "a2enmod", "rewrite")
	e.RunCommandWithExitCode(ctx, "a2enmod", "ssl")
	e.RunCommandWithExitCode(ctx, "a2enmod", "headers")
	e.RunCommandWithExitCode(ctx, "a2enmod", "proxy")
	e.RunCommandWithExitCode(ctx, "a2enmod", "proxy_fcgi")
	e.RunCommandWithExitCode(ctx, "a2enmod", "fcgid")

	// Create sites directories
	os.MkdirAll("/etc/apache2/sites-available", 0755)
	os.MkdirAll("/etc/apache2/sites-enabled", 0755)

	// Remove default site
	os.Remove("/etc/apache2/sites-enabled/000-default.conf")

	// Apache is disabled by default - user must start manually
	// This prevents port conflicts with Nginx
	e.RunCommandWithExitCode(ctx, "systemctl", "stop", "apache2")
	e.RunCommandWithExitCode(ctx, "systemctl", "disable", "apache2")

	output.WriteString("Apache installed (disabled by default - start manually when needed)\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionPHP installs a specific PHP version
func (e *Executor) handleProvisionPHP(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID  int64  `json:"step_id"`
		Version string `json:"version"` // e.g., "8.3"
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return comm.JobResult{Success: false, Error: err.Error()}
	}

	if p.Version == "" {
		p.Version = "8.3"
	}

	log.Info().Int64("step_id", p.StepID).Str("version", p.Version).Msg("Provisioning PHP")
	var output strings.Builder

	// Check if already installed
	fpmService := fmt.Sprintf("php%s-fpm", p.Version)
	checkCmd := fmt.Sprintf("/usr/sbin/php-fpm%s", p.Version)
	if _, err := os.Stat(checkCmd); err == nil {
		output.WriteString(fmt.Sprintf("PHP %s is already installed\n", p.Version))
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", fpmService)
		e.RunCommandWithExitCode(ctx, "systemctl", "start", fpmService)
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// Add PHP repository
	output.WriteString("=== Adding PHP repository ===\n")
	e.RunCommandWithExitCode(ctx, "add-apt-repository", "-y", "ppa:ondrej/php")
	e.RunCommandWithExitCode(ctx, "apt-get", "update", "-qq")

	// Install PHP and extensions
	output.WriteString(fmt.Sprintf("=== Installing PHP %s ===\n", p.Version))
	packages := []string{
		fmt.Sprintf("php%s-fpm", p.Version),
		fmt.Sprintf("php%s-cli", p.Version),
		fmt.Sprintf("php%s-common", p.Version),
		fmt.Sprintf("php%s-mysql", p.Version),
		fmt.Sprintf("php%s-pgsql", p.Version),
		fmt.Sprintf("php%s-sqlite3", p.Version),
		fmt.Sprintf("php%s-xml", p.Version),
		fmt.Sprintf("php%s-curl", p.Version),
		fmt.Sprintf("php%s-mbstring", p.Version),
		fmt.Sprintf("php%s-zip", p.Version),
		fmt.Sprintf("php%s-gd", p.Version),
		fmt.Sprintf("php%s-bcmath", p.Version),
		fmt.Sprintf("php%s-intl", p.Version),
		fmt.Sprintf("php%s-redis", p.Version),
	}

	args := append([]string{"install", "-y", "-qq"}, packages...)
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", args...)
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: fmt.Sprintf("Failed to install PHP %s: %s", p.Version, installErr.Error())}
	}

	// Try to install imagick (may fail on some systems)
	e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", fmt.Sprintf("php%s-imagick", p.Version))

	// Create log directory
	logDir := fmt.Sprintf("/var/log/php%s-fpm", p.Version)
	os.MkdirAll(logDir, 0755)
	e.RunCommandWithExitCode(ctx, "chown", "www-data:www-data", logDir)

	// Enable and start
	e.RunCommandWithExitCode(ctx, "systemctl", "enable", fpmService)
	e.RunCommandWithExitCode(ctx, "systemctl", "start", fpmService)

	output.WriteString(fmt.Sprintf("PHP %s installed and running\n", p.Version))
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionMariaDB installs and configures MariaDB
func (e *Executor) handleProvisionMariaDB(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID         int64  `json:"step_id"`
		Version        string `json:"version"`
		StartsDisabled bool   `json:"starts_disabled"`
		Force          bool   `json:"force"` // If true, re-generate credentials even if they exist
	}
	json.Unmarshal(payload, &p)

	if p.Version == "" {
		p.Version = "11.4" // Default LTS version
	}

	log.Info().Int64("step_id", p.StepID).Str("version", p.Version).Bool("force", p.Force).Msg("Provisioning MariaDB")
	var output strings.Builder

	// If force flag is set, remove existing credentials to regenerate them
	if p.Force {
		output.WriteString("=== Force mode: Regenerating credentials ===\n")
		configDir := "/opt/sitekit/config"
		os.Remove(configDir + "/.mysql_root")
		os.Remove(configDir + "/.mysql_sitekit")
	}

	// Check if MariaDB is properly installed (binary AND data directory must exist)
	mariadbBinaryExists := false
	mariadbDataExists := false

	if _, err := os.Stat("/usr/bin/mariadb"); err == nil {
		mariadbBinaryExists = true
	} else if _, err := os.Stat("/usr/bin/mysql"); err == nil {
		// Check if the mysql binary is actually MariaDB
		versionOut, _, _ := e.RunCommandWithExitCode(ctx, "mysql", "--version")
		if strings.Contains(strings.ToLower(versionOut), "mariadb") {
			mariadbBinaryExists = true
		}
	}

	// Check if data directory exists and has data
	if _, err := os.Stat("/var/lib/mysql/mysql"); err == nil {
		mariadbDataExists = true
	}

	if mariadbBinaryExists && mariadbDataExists {
		output.WriteString("MariaDB is already installed\n")
		// Stop MySQL if it's running (to avoid port conflict)
		if e.isServiceActive(ctx, "mysql") {
			output.WriteString("Stopping MySQL to start MariaDB\n")
			e.RunCommandWithExitCode(ctx, "systemctl", "stop", "mysql")
			e.RunCommandWithExitCode(ctx, "systemctl", "disable", "mysql")
		}
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "mariadb")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "mariadb")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// If binary exists but data doesn't, we need to reinstall
	if mariadbBinaryExists && !mariadbDataExists {
		output.WriteString("MariaDB binary exists but data directory missing, reinstalling...\n")
		e.RunCommandWithExitCode(ctx, "apt-get", "purge", "-y", "mariadb-server", "mariadb-client")
		e.RunCommandWithExitCode(ctx, "rm", "-rf", "/var/lib/mysql", "/etc/mysql")
	}

	// Stop MySQL if it's running before installing MariaDB
	if e.isServiceActive(ctx, "mysql") {
		output.WriteString("Stopping MySQL before installing MariaDB\n")
		e.RunCommandWithExitCode(ctx, "systemctl", "stop", "mysql")
		e.RunCommandWithExitCode(ctx, "systemctl", "disable", "mysql")
	}

	output.WriteString("=== Adding MariaDB official repository ===\n")
	output.WriteString("=== Installing MariaDB from the signed distribution repository ===\n")
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "mariadb-server", "mariadb-client")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install MariaDB: " + installErr.Error()}
	}

	e.RunCommandWithExitCode(ctx, "systemctl", "enable", "mariadb")
	e.RunCommandWithExitCode(ctx, "systemctl", "start", "mariadb")

	// Check if credentials already exist
	configDir := "/opt/sitekit/config"
	os.MkdirAll(configDir, 0755)

	if _, err := os.Stat(configDir + "/.mysql_root"); err == nil {
		output.WriteString("MariaDB credentials already configured\n")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// Generate and set root password
	rootPass, _, _ := e.RunCommandWithExitCode(ctx, "openssl", "rand", "-base64", "24")
	rootPass = strings.TrimSpace(rootPass)

	// Secure the installation (first command runs without auth, then use secure method)
	e.runMySQLCommandNoAuth(ctx, fmt.Sprintf("ALTER USER 'root'@'localhost' IDENTIFIED BY '%s';", rootPass))
	e.runMySQLCommand(ctx, "root", rootPass, "DELETE FROM mysql.user WHERE User='';")
	e.runMySQLCommand(ctx, "root", rootPass, "DROP DATABASE IF EXISTS test;")
	e.runMySQLCommand(ctx, "root", rootPass, "FLUSH PRIVILEGES;")

	if err := os.WriteFile(configDir+"/.mysql_root", []byte(rootPass), 0600); err != nil {
		output.WriteString(fmt.Sprintf("Warning: failed to save root password: %v\n", err))
	}

	// Create sitekit system user
	sitekitPass, _, _ := e.RunCommandWithExitCode(ctx, "openssl", "rand", "-base64", "24")
	sitekitPass = strings.TrimSpace(sitekitPass)

	e.runMySQLCommand(ctx, "root", rootPass,
		fmt.Sprintf("CREATE USER IF NOT EXISTS 'sitekit'@'localhost' IDENTIFIED BY '%s';", sitekitPass))
	e.runMySQLCommand(ctx, "root", rootPass,
		"GRANT ALL PRIVILEGES ON *.* TO 'sitekit'@'localhost' WITH GRANT OPTION;")
	e.runMySQLCommand(ctx, "root", rootPass, "FLUSH PRIVILEGES;")

	if err := os.WriteFile(configDir+"/.mysql_sitekit", []byte(sitekitPass), 0600); err != nil {
		output.WriteString(fmt.Sprintf("Warning: failed to save sitekit password: %v\n", err))
	}

	// Update agent config with database credentials
	e.addAgentConfigWithMySQLIfMissing(sitekitPass)

	output.WriteString("MariaDB installed and secured\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionMySQL installs and configures MySQL
// If MariaDB is running, MySQL is installed but kept stopped (user can switch via UI)
func (e *Executor) handleProvisionMySQL(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID         int64  `json:"step_id"`
		Version        string `json:"version"`
		StartsDisabled bool   `json:"starts_disabled"`
		Force          bool   `json:"force"` // If true, re-generate credentials even if they exist
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return comm.JobResult{Success: false, Error: err.Error()}
	}

	if p.Version == "" {
		p.Version = "8.4" // Default to LTS
	}

	log.Info().Int64("step_id", p.StepID).Str("version", p.Version).Bool("force", p.Force).Msg("Provisioning MySQL")
	var output strings.Builder

	// Check if MySQL is already installed
	mysqlInstalled := false
	if _, err := os.Stat(e.mysqlBinaryPath); err == nil {
		versionOut, _, _ := e.RunCommandWithExitCode(ctx, "mysql", "--version")
		if !strings.Contains(strings.ToLower(versionOut), "mariadb") {
			mysqlInstalled = true
		}
	}

	if mysqlInstalled {
		output.WriteString("MySQL is already installed\n")
		pendingRepairPath := e.mysqlCredentialDir + "/.mysql8_repair_pending"
		_, pendingRepairErr := os.Stat(pendingRepairPath)
		repairPending := pendingRepairErr == nil || !os.IsNotExist(pendingRepairErr)
		if p.Force || readMySQLCredential(e.mysqlCredentialDir+"/.mysql8_sitekit") == "" || repairPending {
			if !e.isServiceActive(ctx, "mysql") {
				return comm.JobResult{Success: false, Output: output.String(), Error: "MySQL is installed but not active; start MySQL before repairing credentials"}
			}
			output.WriteString("=== Repairing MySQL 8 credentials ===\n")
			if err := e.repairMySQLCredentials(ctx); err != nil {
				return comm.JobResult{Success: false, Output: output.String(), Error: err.Error()}
			}
			output.WriteString("MySQL credentials repaired\n")
			return comm.JobResult{Success: true, Output: output.String()}
		}

		mariadbActive := e.isServiceActive(ctx, "mariadb")
		if mariadbActive || p.StartsDisabled {
			// MariaDB is running or we're asked to keep MySQL disabled
			output.WriteString("MariaDB is active - keeping MySQL stopped\n")
			e.RunCommandWithExitCode(ctx, "systemctl", "stop", "mysql")
			e.RunCommandWithExitCode(ctx, "systemctl", "disable", "mysql")
			output.WriteString("MySQL installed but disabled (activate via SiteKit UI)\n")
		} else {
			e.RunCommandWithExitCode(ctx, "systemctl", "enable", "mysql")
			e.RunCommandWithExitCode(ctx, "systemctl", "start", "mysql")
		}
		return comm.JobResult{Success: true, Output: output.String()}
	}

	mariadbActive := e.isServiceActive(ctx, "mariadb")
	output.WriteString("=== Installing MySQL ===\n")

	installOut, _, installErr := e.runCommandWithExitCode(
		ctx,
		"apt-get",
		[]string{"install", "-y", "-qq", "mysql-server"},
		commandOptions{env: []string{"DEBIAN_FRONTEND=noninteractive"}},
	)
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install MySQL: " + installErr.Error()}
	}

	// Decide whether to start MySQL based on MariaDB status
	if mariadbActive || p.StartsDisabled {
		// MariaDB is running - keep MySQL stopped to avoid port conflict
		output.WriteString("MariaDB is active - keeping MySQL stopped\n")
		e.RunCommandWithExitCode(ctx, "systemctl", "stop", "mysql")
		e.RunCommandWithExitCode(ctx, "systemctl", "disable", "mysql")
	} else {
		// No MariaDB running - MySQL can be active
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "mysql")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "mysql")
	}

	if e.isServiceActive(ctx, "mysql") {
		if err := e.repairMySQLCredentials(ctx); err != nil {
			return comm.JobResult{Success: false, Output: output.String(), Error: err.Error()}
		}
	} else {
		output.WriteString("MySQL credentials will be configured when MySQL is activated\n")
	}

	if mariadbActive || p.StartsDisabled {
		output.WriteString("MySQL installed but disabled (MariaDB is default - switch via SiteKit UI)\n")
	} else {
		output.WriteString("MySQL installed and secured\n")
	}
	return comm.JobResult{Success: true, Output: output.String()}
}

func (e *Executor) repairMySQLCredentials(ctx context.Context) error {
	rootPassword := readMySQLCredential(e.mysqlCredentialDir + "/.mysql8_root")
	adminUser, adminPassword := "root", rootPassword
	adminArgs := []string(nil)
	adminAuthenticated := false
	if rootPassword != "" {
		result, err := e.runMySQLAdminQuery(ctx, adminUser, adminPassword, adminArgs, "SELECT 1;")
		adminAuthenticated = err == nil && result == "1"
	}
	if !adminAuthenticated {
		adminUser, adminPassword = "", ""
		adminArgs = []string{"--protocol=socket", "--user=root"}
		result, err := e.runMySQLAdminQuery(ctx, adminUser, adminPassword, adminArgs, "SELECT 1;")
		adminAuthenticated = err == nil && result == "1"
	}
	if !adminAuthenticated {
		return fmt.Errorf("MySQL credential repair failed: unable to authenticate as MySQL root with saved MySQL 8 credentials or verified socket authentication")
	}

	if err := os.MkdirAll(e.mysqlCredentialDir, 0700); err != nil {
		return fmt.Errorf("create MySQL credential directory: %w", err)
	}
	passwordBytes := make([]byte, 32)
	if _, err := cryptorand.Read(passwordBytes); err != nil {
		return fmt.Errorf("generate MySQL credential: %w", err)
	}
	sitekitPassword := hex.EncodeToString(passwordBytes)
	pendingRepairPath := e.mysqlCredentialDir + "/.mysql8_repair_pending"
	if err := atomicWriteSecret(pendingRepairPath, []byte("pending")); err != nil {
		return fmt.Errorf("mark MySQL credential repair as pending: %w", err)
	}
	queries := []string{
		"CREATE USER IF NOT EXISTS 'sitekit'@'localhost' IDENTIFIED WITH caching_sha2_password BY '" + sitekitPassword + "';",
		"GRANT " + mysqlAdminPrivileges + " ON *.* TO 'sitekit'@'localhost';",
		"GRANT " + mysqlDatabasePrivileges + " ON *.* TO 'sitekit'@'localhost' WITH GRANT OPTION;",
		"ALTER USER 'sitekit'@'localhost' IDENTIFIED WITH caching_sha2_password BY '" + sitekitPassword + "';",
	}
	for _, query := range queries {
		if _, err := e.runMySQLAdminQuery(ctx, adminUser, adminPassword, adminArgs, query); err != nil {
			return fmt.Errorf("MySQL credential repair failed while updating the sitekit account")
		}
	}

	if err := atomicWriteSecret(e.mysqlCredentialDir+"/.mysql8_sitekit", []byte(sitekitPassword)); err != nil {
		return fmt.Errorf("save MySQL 8 sitekit credential: %w", err)
	}
	if err := e.updateAgentConfigWithMySQL(sitekitPassword); err != nil {
		return fmt.Errorf("save MySQL credentials to agent config: %w", err)
	}
	if err := os.Remove(pendingRepairPath); err != nil {
		return fmt.Errorf("clear MySQL credential repair marker: %w", err)
	}
	e.mysqlConfig.User = "sitekit"
	e.mysqlConfig.Password = sitekitPassword
	return nil
}

func (e *Executor) runMySQLAdminQuery(ctx context.Context, user, password string, args []string, query string) (string, error) {
	clientArgs := append([]string{"--batch", "--skip-column-names"}, args...)
	output, exitCode, err := e.runMySQLProgramWithCredentials(
		ctx,
		"mysql",
		user,
		password,
		clientArgs,
		strings.NewReader(query+"\n"),
		nil,
	)
	if err != nil || exitCode != 0 {
		return "", fmt.Errorf("MySQL command failed")
	}
	return strings.TrimSpace(output), nil
}

// handleProvisionPostgreSQL installs and configures PostgreSQL
func (e *Executor) handleProvisionPostgreSQL(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID  int64  `json:"step_id"`
		Version string `json:"version"`
		Force   bool   `json:"force"` // If true, re-generate credentials even if they exist
	}
	json.Unmarshal(payload, &p)

	if p.Version == "" {
		p.Version = "17" // Latest stable
	}

	log.Info().Int64("step_id", p.StepID).Str("version", p.Version).Bool("force", p.Force).Msg("Provisioning PostgreSQL")
	var output strings.Builder

	// If force flag is set, remove existing credentials to regenerate them
	if p.Force {
		output.WriteString("=== Force mode: Regenerating credentials ===\n")
		configDir := "/opt/sitekit/config"
		os.Remove(configDir + "/.pgsql_sitekit")
	}

	// Check if already installed
	if _, err := os.Stat("/usr/bin/psql"); err == nil {
		output.WriteString("PostgreSQL is already installed\n")
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "postgresql")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "postgresql")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	output.WriteString("=== Installing PostgreSQL from the signed distribution repository ===\n")
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "postgresql", "postgresql-contrib")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install PostgreSQL: " + installErr.Error()}
	}

	e.RunCommandWithExitCode(ctx, "systemctl", "enable", "postgresql")
	e.RunCommandWithExitCode(ctx, "systemctl", "start", "postgresql")

	// Check if credentials already exist
	configDir := "/opt/sitekit/config"
	os.MkdirAll(configDir, 0755)

	if _, err := os.Stat(configDir + "/.pgsql_sitekit"); err == nil {
		output.WriteString("PostgreSQL credentials already configured\n")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// Create sitekit user
	sitekitPgPass, _, _ := e.RunCommandWithExitCode(ctx, "openssl", "rand", "-base64", "24")
	sitekitPgPass = strings.TrimSpace(sitekitPgPass)

	quotedPassword, err := quotePostgresString(sitekitPgPass)
	if err != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: err.Error()}
	}
	if out, _, err := e.runPostgresQuery(ctx,
		fmt.Sprintf("CREATE USER sitekit WITH SUPERUSER CREATEDB CREATEROLE PASSWORD %s;", quotedPassword),
	); err != nil {
		return comm.JobResult{Success: false, Output: output.String() + out, Error: err.Error()}
	}

	os.WriteFile(configDir+"/.pgsql_sitekit", []byte(sitekitPgPass), 0600)

	// Update agent config with database credentials
	e.updateAgentConfigWithPostgreSQL(sitekitPgPass)

	output.WriteString("PostgreSQL installed and configured\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionRedis installs and configures Redis
func (e *Executor) handleProvisionRedis(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID int64 `json:"step_id"`
	}
	json.Unmarshal(payload, &p)

	log.Info().Int64("step_id", p.StepID).Msg("Provisioning Redis")
	var output strings.Builder

	// Check if properly installed (binary AND config file must exist)
	binaryExists := false
	configExists := false

	if _, err := os.Stat("/usr/bin/redis-server"); err == nil {
		binaryExists = true
	}
	if _, err := os.Stat("/etc/redis/redis.conf"); err == nil {
		configExists = true
	}

	if binaryExists && configExists {
		output.WriteString("Redis is already installed\n")
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "redis-server")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "redis-server")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// If binary exists but config doesn't, reinstall
	if binaryExists && !configExists {
		output.WriteString("Redis binary exists but config missing, reinstalling...\n")
		e.RunCommandWithExitCode(ctx, "apt-get", "purge", "-y", "redis-server")
		e.RunCommandWithExitCode(ctx, "rm", "-rf", "/etc/redis", "/var/lib/redis")
	}

	output.WriteString("=== Installing Redis ===\n")
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "redis-server")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Redis: " + installErr.Error()}
	}

	e.RunCommandWithExitCode(ctx, "systemctl", "enable", "redis-server")
	e.RunCommandWithExitCode(ctx, "systemctl", "start", "redis-server")

	output.WriteString("Redis installed and running\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionMemcached installs Memcached
func (e *Executor) handleProvisionMemcached(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID int64 `json:"step_id"`
	}
	json.Unmarshal(payload, &p)

	log.Info().Int64("step_id", p.StepID).Msg("Provisioning Memcached")
	var output strings.Builder

	if _, err := os.Stat("/usr/bin/memcached"); err == nil {
		output.WriteString("Memcached is already installed\n")
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "memcached")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "memcached")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	output.WriteString("=== Installing Memcached ===\n")
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "memcached", "libmemcached-tools")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Memcached: " + installErr.Error()}
	}

	e.RunCommandWithExitCode(ctx, "systemctl", "enable", "memcached")
	e.RunCommandWithExitCode(ctx, "systemctl", "start", "memcached")

	output.WriteString("Memcached installed and running\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionComposer installs Composer
func (e *Executor) handleProvisionComposer(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID int64 `json:"step_id"`
	}
	json.Unmarshal(payload, &p)

	log.Info().Int64("step_id", p.StepID).Msg("Provisioning Composer")
	var output strings.Builder

	if _, _, err := e.RunCommandWithExitCode(ctx, "composer", "--version"); err == nil {
		output.WriteString("Composer is already installed\n")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	output.WriteString("=== Installing Composer ===\n")

	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "composer")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Composer: " + installErr.Error()}
	}

	if _, _, err := e.RunCommandWithExitCode(ctx, "composer", "--version"); err != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Composer"}
	}

	output.WriteString("Composer installed successfully\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionNode installs Node.js
func (e *Executor) handleProvisionNode(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID  int64  `json:"step_id"`
		Version string `json:"version"` // e.g., "20"
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return comm.JobResult{Success: false, Error: err.Error()}
	}

	if p.Version == "" {
		p.Version = "24" // Active LTS
	}

	log.Info().Int64("step_id", p.StepID).Str("version", p.Version).Msg("Provisioning Node.js")
	var output strings.Builder

	if _, err := os.Stat("/usr/bin/node"); err == nil {
		nodeVersion, _, _ := e.RunCommandWithExitCode(ctx, "node", "-v")
		output.WriteString(fmt.Sprintf("Node.js is already installed: %s\n", strings.TrimSpace(nodeVersion)))
		return comm.JobResult{Success: true, Output: output.String()}
	}

	output.WriteString(fmt.Sprintf("=== Installing Node.js %s ===\n", p.Version))

	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "nodejs")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Node.js: " + installErr.Error()}
	}

	if _, _, err := e.RunCommandWithExitCode(ctx, "corepack", "enable"); err != nil {
		output.WriteString("Warning: Corepack is unavailable; projects must provide their own package manager\n")
	}

	nodeVersion, _, _ := e.RunCommandWithExitCode(ctx, "node", "-v")
	output.WriteString(fmt.Sprintf("Node.js %s installed successfully\n", strings.TrimSpace(nodeVersion)))
	return comm.JobResult{Success: true, Output: output.String()}
}

// handleProvisionSupervisor installs Supervisor
func (e *Executor) handleProvisionSupervisor(ctx context.Context, payload json.RawMessage) comm.JobResult {
	var p struct {
		StepID int64 `json:"step_id"`
	}
	json.Unmarshal(payload, &p)

	log.Info().Int64("step_id", p.StepID).Msg("Provisioning Supervisor")
	var output strings.Builder

	// Check if properly installed (binary AND config file must exist)
	binaryExists := false
	configExists := false

	if _, err := os.Stat("/usr/bin/supervisord"); err == nil {
		binaryExists = true
	}
	if _, err := os.Stat("/etc/supervisor/supervisord.conf"); err == nil {
		configExists = true
	}

	if binaryExists && configExists {
		output.WriteString("Supervisor is already installed\n")
		e.RunCommandWithExitCode(ctx, "systemctl", "enable", "supervisor")
		e.RunCommandWithExitCode(ctx, "systemctl", "start", "supervisor")
		return comm.JobResult{Success: true, Output: output.String()}
	}

	// If binary exists but config doesn't, reinstall
	if binaryExists && !configExists {
		output.WriteString("Supervisor binary exists but config missing, reinstalling...\n")
		e.RunCommandWithExitCode(ctx, "apt-get", "purge", "-y", "supervisor")
		e.RunCommandWithExitCode(ctx, "rm", "-rf", "/etc/supervisor")
	}

	output.WriteString("=== Installing Supervisor ===\n")
	installOut, _, installErr := e.RunCommandWithExitCode(ctx, "apt-get", "install", "-y", "-qq", "supervisor")
	output.WriteString(installOut)
	if installErr != nil {
		return comm.JobResult{Success: false, Output: output.String(), Error: "Failed to install Supervisor: " + installErr.Error()}
	}

	e.RunCommandWithExitCode(ctx, "systemctl", "enable", "supervisor")
	e.RunCommandWithExitCode(ctx, "systemctl", "start", "supervisor")

	output.WriteString("Supervisor installed and running\n")
	return comm.JobResult{Success: true, Output: output.String()}
}

// Helper to update agent config with MySQL credentials
func (e *Executor) addAgentConfigWithMySQLIfMissing(password string) {
	content, err := os.ReadFile(e.agentConfigPath)
	if err != nil {
		return
	}
	var document yaml.Node
	if yaml.Unmarshal(content, &document) != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return
	}
	root := document.Content[0]
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value == "mysql" {
			return
		}
	}
	_ = e.updateAgentConfigWithMySQL(password)
}

func (e *Executor) updateAgentConfigWithMySQL(password string) error {
	content, err := os.ReadFile(e.agentConfigPath)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(content, &document); err != nil {
		return fmt.Errorf("parse agent config")
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("agent config root must be a mapping")
	}

	root := document.Content[0]
	var mysqlNode *yaml.Node
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value == "mysql" {
			mysqlNode = root.Content[index+1]
			break
		}
	}
	if mysqlNode == nil || mysqlNode.Kind != yaml.MappingNode {
		mysqlNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLMappingValue(root, "mysql", mysqlNode)
	}
	setYAMLMappingValue(mysqlNode, "host", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "localhost"})
	setYAMLMappingValue(mysqlNode, "port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "3306"})
	setYAMLMappingValue(mysqlNode, "user", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "sitekit"})
	setYAMLMappingValue(mysqlNode, "password", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: password})
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode agent config")
	}
	return atomicWriteSecret(e.agentConfigPath, updated)
}

func setYAMLMappingValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content[index+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		value,
	)
}

// Helper to update agent config with PostgreSQL credentials
func (e *Executor) updateAgentConfigWithPostgreSQL(password string) {
	configPath := "/opt/sitekit/agent.yaml"
	content, err := os.ReadFile(configPath)
	if err != nil {
		return
	}

	config := string(content)

	// Check if postgresql section exists
	if !strings.Contains(config, "postgresql:") {
		// Add postgresql section
		pgConfig := fmt.Sprintf(`
postgresql:
  host: "localhost"
  port: 5432
  user: "sitekit"
  password: "%s"
`, password)
		config += pgConfig
		os.WriteFile(configPath, []byte(config), 0600)
	}
}

// isServiceActive checks if a systemd service is currently running
func (e *Executor) isServiceActive(ctx context.Context, serviceName string) bool {
	out, _, _ := e.RunCommandWithExitCode(ctx, "systemctl", "is-active", serviceName)
	return strings.TrimSpace(out) == "active"
}

// isServiceInstalled checks if a systemd service unit exists
func (e *Executor) isServiceInstalled(ctx context.Context, serviceName string) bool {
	_, exitCode, _ := e.RunCommandWithExitCode(ctx, "systemctl", "list-unit-files", serviceName+".service")
	return exitCode == 0
}

// runMySQLCommand executes a MySQL command securely without exposing password in process list
// Uses a temporary defaults file instead of passing password as command argument
func (e *Executor) runMySQLCommand(ctx context.Context, user, password, query string) (string, int, error) {
	return e.runMySQLProgramWithCredentials(
		ctx,
		mysqlProgram(),
		user,
		password,
		nil,
		strings.NewReader(query+"\n"),
		nil,
	)
}

// runMySQLCommandNoAuth executes a MySQL command without authentication (for initial setup)
// Uses sudo to leverage unix_socket authentication for MariaDB/MySQL
func (e *Executor) runMySQLCommandNoAuth(ctx context.Context, query string) (string, int, error) {
	return e.runCommandWithExitCode(
		ctx,
		mysqlProgram(),
		nil,
		commandOptions{stdin: strings.NewReader(query + "\n")},
	)
}
