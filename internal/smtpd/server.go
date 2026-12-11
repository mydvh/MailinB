// Package smtpd is the SMTP side of MailinB: it authenticates applications with
// a project SMTP credential and traps every message into that project.
package smtpd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/config"
	"github.com/mydvh/MailinB/internal/mailparse"
	"github.com/mydvh/MailinB/internal/store"
)

var (
	errAuthRequired = &smtp.SMTPError{Code: 530, EnhancedCode: smtp.EnhancedCode{5, 7, 0}, Message: "Authentication required"}
	errAuthFailed   = &smtp.SMTPError{Code: 535, EnhancedCode: smtp.EnhancedCode{5, 7, 8}, Message: "Authentication credentials invalid"}
	errTooManyFails = &smtp.SMTPError{Code: 454, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "Too many failed authentication attempts, try again later"}
	errTempFailure  = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Temporary server error, try again later"}
	errUnknownMech  = &smtp.SMTPError{Code: 504, EnhancedCode: smtp.EnhancedCode{5, 7, 4}, Message: "Unsupported authentication mechanism"}
	errTooBig       = &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Message too big"}
)

// Server wraps the go-smtp server.
type Server struct {
	srv *smtp.Server
}

type backend struct {
	store    *store.Store
	limiter  *auth.Limiter
	log      *slog.Logger
	maxBytes int64
}

// New builds the SMTP server from the config.
func New(cfg config.Config, st *store.Store, limiter *auth.Limiter, log *slog.Logger) (*Server, error) {
	be := &backend{store: st, limiter: limiter, log: log, maxBytes: cfg.SMTPMaxMessageBytes}
	s := smtp.NewServer(be)
	s.Addr = cfg.SMTPAddr
	s.Domain = cfg.SMTPHostname
	s.MaxMessageBytes = cfg.SMTPMaxMessageBytes
	s.MaxRecipients = cfg.SMTPMaxRecipients
	s.ReadTimeout = 2 * time.Minute
	s.WriteTimeout = 2 * time.Minute
	s.AllowInsecureAuth = cfg.SMTPAllowInsecureAuth
	if cfg.SMTPTLSCert != "" {
		cert, err := tls.LoadX509KeyPair(cfg.SMTPTLSCert, cfg.SMTPTLSKey)
		if err != nil {
			return nil, fmt.Errorf("load SMTP TLS certificate: %w", err)
		}
		s.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	return &Server{srv: s}, nil
}

// ListenAndServe listens on the configured address.
func (s *Server) ListenAndServe() error { return s.srv.ListenAndServe() }

// Serve accepts connections on l.
func (s *Server) Serve(l net.Listener) error { return s.srv.Serve(l) }

// Close stops the server.
func (s *Server) Close() error { return s.srv.Close() }

func (b *backend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	return &session{b: b, remote: remoteIP(c.Conn().RemoteAddr())}, nil
}

type session struct {
	b       *backend
	remote  string
	cred    *store.SMTPCredential
	project *store.Project
	from    string
	rcpts   []string
}

var _ smtp.AuthSession = (*session)(nil)

func (s *session) AuthMechanisms() []string { return []string{"PLAIN", "LOGIN"} }

func (s *session) Auth(mech string) (sasl.Server, error) {
	switch strings.ToUpper(mech) {
	case "PLAIN":
		return sasl.NewPlainServer(func(identity, username, password string) error {
			if identity != "" && identity != username {
				return errAuthFailed
			}
			return s.authenticate(username, password)
		}), nil
	case "LOGIN":
		return &loginServer{authenticate: s.authenticate}, nil
	}
	return nil, errUnknownMech
}

func (s *session) authenticate(username, password string) error {
	key := "smtp:" + s.remote
	if !s.b.limiter.Allowed(key) {
		return errTooManyFails
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cred, project, err := s.b.store.SMTPCredentialByUsername(ctx, username)
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.DummyVerify(password)
	case err != nil:
		s.b.log.Error("smtp auth lookup failed", "err", err)
		return errTempFailure
	}
	if err != nil || cred.Revoked || project.Disabled || !auth.VerifyPassword(password, cred.PasswordHash) {
		s.b.limiter.Fail(key)
		s.b.log.Warn("smtp auth failed", "username", username, "remote", s.remote)
		return errAuthFailed
	}
	s.b.limiter.Success(key)
	s.cred, s.project = &cred, &project
	if err := s.b.store.TouchSMTPCredential(ctx, cred.ID); err != nil {
		s.b.log.Warn("update credential last use", "err", err)
	}
	return nil
}

func (s *session) Mail(from string, _ *smtp.MailOptions) error {
	if s.project == nil {
		return errAuthRequired
	}
	s.from = from
	s.rcpts = nil
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	if s.project == nil {
		return errAuthRequired
	}
	addr := store.NormalizeAddress(to)
	if addr == "" {
		return &smtp.SMTPError{Code: 501, EnhancedCode: smtp.EnhancedCode{5, 1, 3}, Message: "Invalid recipient"}
	}
	s.rcpts = append(s.rcpts, addr)
	return nil
}

func (s *session) Data(r io.Reader) error {
	if s.project == nil {
		return errAuthRequired
	}
	raw, err := io.ReadAll(io.LimitReader(r, s.b.maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > s.b.maxBytes {
		return errTooBig
	}
	sum := mailparse.Summarize(raw)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	msg, err := s.b.store.SaveMessage(ctx, store.NewMessage{
		ProjectID:        s.project.ID,
		SMTPCredentialID: s.cred.ID,
		EnvelopeFrom:     s.from,
		Recipients:       s.rcpts,
		RemoteAddr:       s.remote,
		Raw:              raw,
		MessageID:        sum.MessageID,
		From:             sum.From,
		To:               sum.To,
		Cc:               sum.Cc,
		Subject:          sum.Subject,
		Snippet:          sum.Snippet,
		Attachments:      sum.Attachments,
	})
	if err != nil {
		s.b.log.Error("store message", "project", s.project.Slug, "err", err)
		return errTempFailure
	}
	s.b.log.Info("message trapped", "project", s.project.Slug, "id", msg.ID,
		"size", msg.Size, "recipients", len(msg.Recipients), "remote", s.remote)
	return nil
}

func (s *session) Reset() {
	s.from = ""
	s.rcpts = nil
}

func (s *session) Logout() error { return nil }

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

// loginServer implements the (non-standard but widely used) AUTH LOGIN mechanism.
type loginServer struct {
	step         int
	username     string
	authenticate func(username, password string) error
}

func (l *loginServer) Next(response []byte) ([]byte, bool, error) {
	switch l.step {
	case 0:
		if len(response) > 0 { // initial response carries the username
			l.username = string(response)
			l.step = 2
			return []byte("Password:"), false, nil
		}
		l.step = 1
		return []byte("Username:"), false, nil
	case 1:
		l.username = string(response)
		l.step = 2
		return []byte("Password:"), false, nil
	case 2:
		l.step = 3
		return nil, true, l.authenticate(l.username, string(response))
	}
	return nil, true, errors.New("unexpected client response")
}
