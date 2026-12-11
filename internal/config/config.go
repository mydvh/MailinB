// Package config loads MailinB settings from MAILINB_* environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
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
	if c.SessionTTL < time.Minute {
		errs = append(errs, errors.New("MAILINB_SESSION_TTL must be at least 1m"))
	}
	return c, errors.Join(errs...)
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
