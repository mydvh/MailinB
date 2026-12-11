// Package web serves the per-project webmail.
package web

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/config"
	"github.com/mydvh/MailinB/internal/mailparse"
	"github.com/mydvh/MailinB/internal/projects"
	"github.com/mydvh/MailinB/internal/store"
)

//go:embed assets
var assets embed.FS

const sessionCookie = "mailinb_session"

// Server is the HTTP handler set.
type Server struct {
	cfg     config.Config
	store   *store.Store
	limiter *auth.Limiter
	log     *slog.Logger
	version string
	pages   map[string]*template.Template
	handler http.Handler

	projects  *projects.Service
	adminHash string // argon2id hash of the admin password; empty = admin disabled
}

// New builds the web server.
func New(cfg config.Config, st *store.Store, limiter *auth.Limiter, log *slog.Logger, version string) (*Server, error) {
	s := &Server{cfg: cfg, store: st, limiter: limiter, log: log, version: version, projects: projects.New(st)}
	if cfg.AdminEnabled() {
		s.adminHash = cfg.AdminPasswordHash
		if s.adminHash == "" {
			h, err := auth.HashPassword(cfg.AdminPassword)
			if err != nil {
				return nil, err
			}
			s.adminHash = h
		}
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	static, err := fs.Sub(assets, "assets/static")
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.Handle("POST /logout", s.authed(s.logout))
	mux.Handle("GET /{$}", s.authed(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/inbox", http.StatusSeeOther)
	}))
	mux.Handle("GET /inbox", s.authed(s.inbox))
	mux.Handle("GET /messages/{id}", s.authed(s.messageView))
	mux.Handle("GET /messages/{id}/body.html", s.authed(s.messageHTML))
	mux.Handle("GET /messages/{id}/raw", s.authed(s.messageRaw))
	mux.Handle("GET /messages/{id}/parts/{idx}", s.authed(s.messagePart))
	mux.Handle("GET /messages/{id}/parts/{idx}/preview", s.authed(s.messagePartPreview))
	mux.Handle("POST /messages/{id}/delete", s.authed(s.messageDelete))
	mux.Handle("POST /messages/{id}/unread", s.authed(s.messageUnread))
	mux.Handle("POST /mailbox/delete", s.authed(s.mailboxDelete))
	if s.adminHash != "" {
		s.registerAdmin(mux)
	}

	s.handler = s.recoverer(s.logRequests(s.securityHeaders(s.checkOrigin(mux))))
	return s, nil
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) loadTemplates() error {
	funcs := template.FuncMap{
		"inboxURL":  inboxURL,
		"msgURL":    msgURL,
		"humanSize": humanSize,
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02 15:04:05 UTC")
		},
		"shortTime": func(t time.Time) string {
			now := time.Now().UTC()
			t = t.UTC()
			if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
				return t.Format("15:04")
			}
			return t.Format("2006-01-02")
		},
		"join": strings.Join,
		"inc":  func(i int) int { return i + 1 },
		"dec":  func(i int) int { return i - 1 },
		"fmtTimePtr": func(t *time.Time) string {
			if t == nil {
				return "never"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
	}
	s.pages = map[string]*template.Template{}
	for _, page := range []string{"login", "inbox", "message",
		"admin_login", "admin_projects", "admin_project", "admin_project_new", "admin_secret"} {
		t, err := template.New(page).Funcs(funcs).ParseFS(assets,
			"assets/templates/layout.html", "assets/templates/"+page+".html")
		if err != nil {
			return fmt.Errorf("parse template %s: %w", page, err)
		}
		s.pages[page] = t
	}
	return nil
}

// pageData is passed to every template.
type pageData struct {
	Version string
	Project *store.Project
	CSRF    string
	Error   string

	// login
	Username string

	// inbox
	Mailboxes []store.Mailbox
	Mailbox   string
	Query     string
	Messages  []store.Message
	Total     int
	AllCount  int
	Page      int
	Pages     int

	// message
	Message     *store.Message
	Parsed      *mailparse.Parsed
	View        string
	HasHTML     bool
	HasRemote   bool // HTML references images on the Internet
	Remote      bool // the member chose to load them for this view
	Raw         string
	RawTooLarge bool

	// admin
	Admin     bool
	AdminUser string
	Notice    string
	Projects  []store.Project
	Target    *store.Project
	Creds     []store.SMTPCredential
	Secrets   []secret
	Form      map[string]string
	SMTPHost  string
	SMTPPort  string
	SMTPTLS   bool
}

// secret is a one-time value shown after creating or resetting a credential.
type secret struct {
	Label  string
	Value  string
	Secret bool
}

func (s *Server) render(w http.ResponseWriter, status int, page string, data *pageData) {
	data.Version = s.version
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, "layout", data); err != nil {
		s.log.Error("render template", "page", page, "err", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Write([]byte("ready"))
}

func inboxURL(mailbox, query string, page int) string {
	v := url.Values{}
	if mailbox != "" {
		v.Set("mailbox", mailbox)
	}
	if query != "" {
		v.Set("q", query)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if len(v) == 0 {
		return "/inbox"
	}
	return "/inbox?" + v.Encode()
}

func msgURL(id, mailbox, view string) string {
	v := url.Values{}
	if mailbox != "" {
		v.Set("mailbox", mailbox)
	}
	if view != "" {
		v.Set("view", view)
	}
	u := "/messages/" + url.PathEscape(id)
	if len(v) > 0 {
		u += "?" + v.Encode()
	}
	return u
}

func humanSize(n any) string {
	var b float64
	switch v := n.(type) {
	case int:
		b = float64(v)
	case int64:
		b = float64(v)
	default:
		return fmt.Sprint(n)
	}
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", b/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", b/(1<<10))
	}
	return fmt.Sprintf("%.0f B", b)
}
