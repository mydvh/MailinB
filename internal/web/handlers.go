package web

import (
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/ids"
	"github.com/mydvh/MailinB/internal/mailparse"
	"github.com/mydvh/MailinB/internal/store"
)

const (
	pageSize      = 50
	maxRawDisplay = 1 << 20 // show raw source inline up to 1 MiB
	htmlBodyCSP   = "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; frame-ancestors 'self'"
	// htmlBodyRemoteCSP additionally lets the HTML body load images from the Internet,
	// after the member asked for it. Scripts, frames and other remote resources stay blocked.
	htmlBodyRemoteCSP = "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; img-src data: https: http:; style-src 'unsafe-inline'; font-src data:; frame-ancestors 'self'"
	// previewCSP is sent with inline image previews.
	previewCSP     = "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'"
	loginFailedMsg = "Invalid username or password."
)

// ---- login ----

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if _, err := s.store.GetSession(r.Context(), c.Value); err == nil {
			http.Redirect(w, r, "/inbox", http.StatusSeeOther)
			return
		}
	}
	s.render(w, http.StatusOK, "login", &pageData{})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	key := "web:" + s.clientIP(r)
	if !s.limiter.Allowed(key) {
		s.render(w, http.StatusTooManyRequests, "login",
			&pageData{Username: username, Error: "Too many failed attempts. Try again later."})
		return
	}

	project, err := s.store.ProjectByWebUsername(r.Context(), username)
	ok := false
	switch {
	case err == nil:
		ok = auth.VerifyPassword(password, project.WebPasswordHash) && !project.Disabled
	case errors.Is(err, store.ErrNotFound):
		auth.DummyVerify(password)
	default:
		s.log.Error("login lookup", "err", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if !ok {
		s.limiter.Fail(key)
		s.log.Warn("web login failed", "username", username, "remote", s.clientIP(r))
		s.render(w, http.StatusUnauthorized, "login", &pageData{Username: username, Error: loginFailedMsg})
		return
	}
	s.limiter.Success(key)

	token, sess, err := s.store.CreateSession(r.Context(), project.ID, s.cfg.SessionTTL)
	if err != nil {
		s.log.Error("create session", "err", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	s.setSessionCookie(w, r, token, sess.ExpiresAt)
	s.log.Info("web login", "project", project.Slug, "remote", s.clientIP(r))
	http.Redirect(w, r, "/inbox", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := s.store.DeleteSession(r.Context(), c.Value); err != nil {
			s.log.Error("delete session", "err", err)
		}
	}
	s.clearCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- inbox ----

func (s *Server) inbox(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	pid := sess.ProjectID
	q := r.URL.Query()
	mailbox := store.NormalizeAddress(q.Get("mailbox"))
	search := strings.TrimSpace(q.Get("q"))
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}

	mailboxes, err := s.store.ListMailboxes(r.Context(), pid)
	if err != nil {
		s.serverError(w, "list mailboxes", err)
		return
	}
	all, err := s.store.CountMessages(r.Context(), pid)
	if err != nil {
		s.serverError(w, "count messages", err)
		return
	}
	msgs, total, err := s.store.ListMessages(r.Context(), store.MessageQuery{
		ProjectID: pid, Mailbox: mailbox, Search: search, Limit: pageSize, Offset: (page - 1) * pageSize,
	})
	if err != nil {
		s.serverError(w, "list messages", err)
		return
	}
	pages := (total + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	s.render(w, http.StatusOK, "inbox", &pageData{
		Project: &sess.Project, CSRF: sess.CSRFToken,
		Mailboxes: mailboxes, Mailbox: mailbox, Query: search,
		Messages: msgs, Total: total, AllCount: all, Page: page, Pages: pages,
	})
}

func (s *Server) mailboxDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	mailbox := store.NormalizeAddress(r.PostFormValue("mailbox"))
	n, err := s.store.DeleteMessages(r.Context(), sess.ProjectID, mailbox)
	if err != nil {
		s.serverError(w, "delete messages", err)
		return
	}
	s.log.Info("messages deleted", "project", sess.Project.Slug, "mailbox", mailbox, "count", n)
	http.Redirect(w, r, inboxURL(mailbox, "", 1), http.StatusSeeOther)
}

// ---- single message ----

// loadMessage fetches a message of the session's project. Any other project's ID is a 404.
func (s *Server) loadMessage(w http.ResponseWriter, r *http.Request) (*store.Session, *store.Message, []byte, bool) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	if !ids.Valid(id) {
		http.NotFound(w, r)
		return nil, nil, nil, false
	}
	m, err := s.store.GetMessage(r.Context(), sess.ProjectID, id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, nil, nil, false
	}
	if err != nil {
		s.serverError(w, "get message", err)
		return nil, nil, nil, false
	}
	raw, err := s.store.ReadRaw(m)
	if err != nil {
		s.serverError(w, "read message file", err)
		return nil, nil, nil, false
	}
	return sess, &m, raw, true
}

func (s *Server) messageView(w http.ResponseWriter, r *http.Request) {
	sess, m, raw, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	parsed, err := mailparse.Parse(raw)
	if err != nil {
		s.log.Warn("parse message", "id", m.ID, "err", err)
	}
	if !m.Read {
		if err := s.store.SetRead(r.Context(), sess.ProjectID, m.ID, true); err != nil {
			s.log.Warn("mark read", "id", m.ID, "err", err)
		}
	}

	hasHTML := strings.TrimSpace(parsed.HTML) != ""
	view := r.URL.Query().Get("view")
	switch view {
	case "html", "text", "headers", "raw":
	default:
		view = "text"
		if hasHTML {
			view = "html"
		}
	}
	if view == "html" && !hasHTML {
		view = "text"
	}
	data := &pageData{
		Project: &sess.Project, CSRF: sess.CSRFToken,
		Mailbox: store.NormalizeAddress(r.URL.Query().Get("mailbox")),
		Message: m, Parsed: parsed, View: view, HasHTML: hasHTML,
		HasRemote: hasHTML && mailparse.HasRemoteContent(parsed.HTML),
		Remote:    r.URL.Query().Get("remote") == "1",
	}
	if view == "raw" {
		if len(raw) > maxRawDisplay {
			data.RawTooLarge = true
		} else {
			data.Raw = string(raw)
		}
	}
	s.render(w, http.StatusOK, "message", data)
}

// messageHTML serves the HTML body for the sandboxed iframe: no scripts, no remote content.
func (s *Server) messageHTML(w http.ResponseWriter, r *http.Request) {
	_, _, raw, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	parsed, _ := mailparse.Parse(raw)
	h := w.Header()
	csp := htmlBodyCSP
	if r.URL.Query().Get("remote") == "1" {
		csp = htmlBodyRemoteCSP
	}
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Content-Type", "text/html; charset=utf-8")
	// Emails are designed for a white background: keep them light even when the browser is in dark mode.
	w.Write([]byte(`<!DOCTYPE html><meta charset="utf-8"><meta name="referrer" content="no-referrer">` +
		`<meta name="color-scheme" content="light"><style>:root{color-scheme:light;background:#fff;color:#000}</style>` +
		`<base target="_blank">`))
	w.Write([]byte(parsed.HTML))
}

func (s *Server) messageRaw(w http.ResponseWriter, r *http.Request) {
	_, m, raw, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": m.ID + ".eml"}))
	w.Write(raw)
}

// messagePartPreview serves an image part inline, for thumbnails and full-size viewing.
// Only raster images whose type is sniffed from the bytes are served; anything else is a 404.
func (s *Server) messagePartPreview(w http.ResponseWriter, r *http.Request) {
	_, _, raw, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	parsed, err := mailparse.Parse(raw)
	if err != nil || idx < 0 || idx >= len(parsed.Parts) || parsed.Parts[idx].PreviewType == "" {
		http.NotFound(w, r)
		return
	}
	part := parsed.Parts[idx]
	h := w.Header()
	h.Set("Content-Type", part.PreviewType)
	h.Set("Content-Security-Policy", previewCSP)
	h.Set("Content-Length", strconv.Itoa(len(part.Content)))
	if d := mime.FormatMediaType("inline", map[string]string{"filename": part.FileName}); d != "" {
		h.Set("Content-Disposition", d)
	}
	w.Write(part.Content)
}

func (s *Server) messagePart(w http.ResponseWriter, r *http.Request) {
	_, m, raw, ok := s.loadMessage(w, r)
	if !ok {
		return
	}
	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	parsed, err := mailparse.Parse(raw)
	if err != nil || idx < 0 || idx >= len(parsed.Parts) {
		http.NotFound(w, r)
		return
	}
	part := parsed.Parts[idx]
	ctype := "application/octet-stream"
	if mt, params, err := mime.ParseMediaType(part.ContentType); err == nil {
		ctype = mime.FormatMediaType(mt, params)
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": part.FileName})
	if disposition == "" {
		disposition = mime.FormatMediaType("attachment", map[string]string{"filename": m.ID + "-part-" + strconv.Itoa(idx)})
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Content-Length", strconv.Itoa(len(part.Content)))
	w.Write(part.Content)
}

func (s *Server) messageDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	if !ids.Valid(id) {
		http.NotFound(w, r)
		return
	}
	err := s.store.DeleteMessage(r.Context(), sess.ProjectID, id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, "delete message", err)
		return
	}
	http.Redirect(w, r, inboxURL(store.NormalizeAddress(r.PostFormValue("mailbox")), "", 1), http.StatusSeeOther)
}

func (s *Server) messageUnread(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	if !ids.Valid(id) {
		http.NotFound(w, r)
		return
	}
	err := s.store.SetRead(r.Context(), sess.ProjectID, id, false)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, "mark unread", err)
		return
	}
	http.Redirect(w, r, inboxURL(store.NormalizeAddress(r.PostFormValue("mailbox")), "", 1), http.StatusSeeOther)
}

func (s *Server) serverError(w http.ResponseWriter, what string, err error) {
	s.log.Error(what, "err", err)
	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
}
