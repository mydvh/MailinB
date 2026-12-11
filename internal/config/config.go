// Package config loads MailinB settings from MAILINB_* environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime settings.
type Config struct {
	DataDir string

	HTTPAddr     string
	CookieSecure string // auto | true | false
	SessionTTL   time.Duration
	TrustProxy   bool

	SMTPAddr              string
	SMTPHostname          string
	SMTPMaxMessageBytes   int64
	SMTPMaxRecipients     int
	SMTPAllowInsecureAuth bool
	SMTPTLSCert           string
	SMTPTLSKey            string
	SMTPPublicPort        string // port applications use; shown in the admin UI

	// Web admin. Enabled only when a password or password hash is set.
	AdminUsername     string
	AdminPassword     string
	AdminPasswordHash string
	AdminSessionTTL   time.Duration
	AdminAllowedIPs   []netip.Prefix

	RetentionDays     int
	RetentionInterval time.Duration

	LogLevel  slog.Level
	LogFormat string // json | text
}

// Load reads the configuration from the environment and validates it.
func Load() (Config, error) {
	var errs []error
	c := Config{
		DataDir:               str("MAILINB_DATA_DIR", "./data"),
		HTTPAddr:              str("MAILINB_HTTP_ADDR", ":8025"),
		CookieSecure:          strings.ToLower(str("MAILINB_COOKIE_SECURE", "auto")),
		SessionTTL:            dur("MAILINB_SESSION_TTL", 12*time.Hour, &errs),
		TrustProxy:            boolean("MAILINB_TRUST_PROXY", false, &errs),
		SMTPAddr:              str("MAILINB_SMTP_ADDR", ":2525"),
		SMTPHostname:          str("MAILINB_SMTP_HOSTNAME", "mailinb.local"),
		SMTPMaxMessageBytes:   int64(integer("MAILINB_SMTP_MAX_MESSAGE_BYTES", 25*1024*1024, &errs)),
		SMTPMaxRecipients:     integer("MAILINB_SMTP_MAX_RECIPIENTS", 100, &errs),
		SMTPAllowInsecureAuth: boolean("MAILINB_SMTP_ALLOW_INSECURE_AUTH", true, &errs),
		SMTPTLSCert:           str("MAILINB_SMTP_TLS_CERT", ""),
		SMTPTLSKey:            str("MAILINB_SMTP_TLS_KEY", ""),
		SMTPPublicPort:        str("MAILINB_SMTP_PUBLIC_PORT", ""),
		AdminUsername:         str("MAILINB_ADMIN_USERNAME", "admin"),
		AdminPassword:         str("MAILINB_ADMIN_PASSWORD", ""),
		AdminPasswordHash:     str("MAILINB_ADMIN_PASSWORD_HASH", ""),
		AdminSessionTTL:       dur("MAILINB_ADMIN_SESSION_TTL", 4*time.Hour, &errs),
		RetentionDays:         integer("MAILINB_RETENTION_DAYS", 7, &errs),
		RetentionInterval:     dur("MAILINB_RETENTION_INTERVAL", time.Hour, &errs),
		LogFormat:             strings.ToLower(str("MAILINB_LOG_FORMAT", "json")),
	}

	switch strings.ToLower(str("MAILINB_LOG_LEVEL", "info")) {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn", "warning":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		errs = append(errs, errors.New("MAILINB_LOG_LEVEL must be debug, info, warn or error"))
	}

	if c.CookieSecure != "auto" && c.CookieSecure != "true" && c.CookieSecure != "false" {
		errs = append(errs, errors.New("MAILINB_COOKIE_SECURE must be auto, true or false"))
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		errs = append(errs, errors.New("MAILINB_LOG_FORMAT must be json or text"))
	}
	if c.RetentionDays < 0 {
		errs = append(errs, errors.New("MAILINB_RETENTION_DAYS must be >= 0 (0 keeps mail forever)"))
	}
	if c.RetentionInterval < time.Minute {
		errs = append(errs, errors.New("MAILINB_RETENTION_INTERVAL must be at least 1m"))
	}
	if c.SMTPMaxMessageBytes < 1024 {
		errs = append(errs, errors.New("MAILINB_SMTP_MAX_MESSAGE_BYTES is too small"))
	}
	if c.SMTPMaxRecipients < 1 {
		errs = append(errs, errors.New("MAILINB_SMTP_MAX_RECIPIENTS must be >= 1"))
	}
	if (c.SMTPTLSCert == "") != (c.SMTPTLSKey == "") {
		errs = append(errs, errors.New("MAILINB_SMTP_TLS_CERT and MAILINB_SMTP_TLS_KEY must be set together"))
	}
	if c.SMTPPublicPort == "" {
		if _, port, err := net.SplitHostPort(c.SMTPAddr); err == nil {
			c.SMTPPublicPort = port
		}
	}
	if c.AdminPassword != "" && c.AdminPasswordHash != "" {
		errs = append(errs, errors.New("set only one of MAILINB_ADMIN_PASSWORD and MAILINB_ADMIN_PASSWORD_HASH"))
	}
	if c.AdminPassword != "" && len(c.AdminPassword) < 12 {
		errs = append(errs, errors.New("MAILINB_ADMIN_PASSWORD must be at least 12 characters"))
	}
	if c.AdminPasswordHash != "" && !strings.HasPrefix(c.AdminPasswordHash, "$argon2id$") {
		errs = append(errs, errors.New("MAILINB_ADMIN_PASSWORD_HASH must be an argon2id hash from `mailinb admin hash-password`"))
	}
	if c.AdminSessionTTL < time.Minute {
		errs = append(errs, errors.New("MAILINB_ADMIN_SESSION_TTL must be at least 1m"))
	}
	if v := str("MAILINB_ADMIN_ALLOWED_IPS", ""); v != "" {
		for _, item := range strings.Split(v, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			p, err := parsePrefix(item)
			if err != nil {
				errs = append(errs, fmt.Errorf("MAILINB_ADMIN_ALLOWED_IPS: %q is not an IP or CIDR", item))
				continue
			}
			c.AdminAllowedIPs = append(c.AdminAllowedIPs, p)
		}
	}
	if c.SessionTTL < time.Minute {
		errs = append(errs, errors.New("MAILINB_SESSION_TTL must be at least 1m"))
	}
	return c, errors.Join(errs...)
}

// AdminEnabled reports whether the web admin is configured.
func (c Config) AdminEnabled() bool { return c.AdminPassword != "" || c.AdminPasswordHash != "" }

// AdminIPAllowed reports whether ip may use the web admin.
func (c Config) AdminIPAllowed(ip string) bool {
	if len(c.AdminAllowedIPs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range c.AdminAllowedIPs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// NewLogger builds the process logger from the config.
func (c Config) NewLogger() *slog.Logger {
	opts := &slog.HandlerOptions{Level: c.LogLevel}
	if c.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}

func str(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func integer(key string, def int, errs *[]error) int {
	v := str(key, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not an integer", key, v))
		return def
	}
	return n
}

func boolean(key string, def bool, errs *[]error) bool {
	v := str(key, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a boolean", key, v))
		return def
	}
	return b
}

func dur(key string, def time.Duration, errs *[]error) time.Duration {
	v := str(key, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a duration (e.g. 30m, 12h)", key, v))
		return def
	}
	return d
}
