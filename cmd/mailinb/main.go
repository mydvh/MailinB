// Command mailinb is the MailinB mail trap: SMTP server, webmail and admin CLI.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/config"
	"github.com/mydvh/MailinB/internal/retention"
	"github.com/mydvh/MailinB/internal/smtpd"
	"github.com/mydvh/MailinB/internal/store"
	"github.com/mydvh/MailinB/internal/web"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `MailinB — multi-project SMTP mail trap

Usage:
  mailinb serve                         Run the SMTP server, webmail and retention worker
  mailinb project <command> [flags]     Manage projects (create, list, reset-web-password, disable, enable, delete)
  mailinb smtp-cred <command> [flags]   Manage SMTP credentials (create, list, revoke)
  mailinb retention run                 Delete messages older than MAILINB_RETENTION_DAYS now
  mailinb admin hash-password           Hash a web admin password for MAILINB_ADMIN_PASSWORD_HASH
  mailinb healthcheck                   Exit 0 when the local web server answers /healthz
  mailinb version                       Print the version

Configuration is read from MAILINB_* environment variables (see README.md).
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}
	var err error
	switch args[0] {
	case "serve":
		err = runServe()
	case "project":
		err = runProject(args[1:])
	case "smtp-cred":
		err = runSMTPCred(args[1:])
	case "retention":
		err = runRetention(args[1:])
	case "admin":
		err = runAdmin(args[1:])
	case "healthcheck":
		err = runHealthcheck()
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func runServe() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	log := cfg.NewLogger()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	smtpServer, err := smtpd.New(cfg, st, auth.NewLimiter(10, 15*time.Minute), log)
	if err != nil {
		return err
	}
	webServer, err := web.New(cfg, st, auth.NewLimiter(10, 15*time.Minute), log, version)
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           webServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	errCh := make(chan error, 2)
	go func() {
		log.Info("smtp server listening", "addr", cfg.SMTPAddr, "hostname", cfg.SMTPHostname,
			"starttls", cfg.SMTPTLSCert != "", "insecure_auth", cfg.SMTPAllowInsecureAuth)
		if err := smtpServer.ListenAndServe(); err != nil && ctx.Err() == nil {
			errCh <- fmt.Errorf("smtp server: %w", err)
		}
	}()
	go func() {
		log.Info("web server listening", "addr", cfg.HTTPAddr, "admin_enabled", cfg.AdminEnabled())
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("web server: %w", err)
		}
	}()
	go retention.New(st, cfg.RetentionDays, cfg.RetentionInterval, log).Run(ctx)

	log.Info("mailinb started", "version", version, "data_dir", cfg.DataDir)
	var runErr error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case runErr = <-errCh:
		log.Error("server failed", "err", runErr)
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Warn("web shutdown", "err", err)
	}
	if err := smtpServer.Close(); err != nil {
		log.Warn("smtp shutdown", "err", err)
	}
	return runErr
}

func runHealthcheck() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("MAILINB_HTTP_ADDR: %w", err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %s", resp.Status)
	}
	return nil
}
