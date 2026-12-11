package web

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/projects"
	"github.com/mydvh/MailinB/internal/store"
)

const adminCookie = "mailinb_admin"

const adminSessionKey ctxKey = 2

// adminNotices maps ?done= codes to messages, so no free text travels in URLs.
var adminNotices = map[string]string{
	"renamed":  "Project renamed.",
	"disabled": "Project disabled. Members were signed out and mail is rejected.",
	"enabled":  "Project enabled.",
	"revoked":  "SMTP credential revoked.",
	"deleted":  "Project deleted.",
}

func (s *Server) registerAdmin(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return s.adminIPGuard(f) }
	a := func(f http.HandlerFunc) http.Handler { return s.adminIPGuard(s.adminAuthed(f)) }

	mux.Handle("GET /admin/login", h(s.adminLoginPage))
	mux.Handle("POST /admin/login", h(s.adminLoginSubmit))
	mux.Handle("POST /admin/logout", a(s.adminLogout))
	mux.Handle("GET /admin", a(s.adminProjects))
	mux.Handle("GET /admin/{$}", h(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
	}))
	mux.Handle("GET /admin/projects/new", a(s.adminNewProjectPage))
	mux.Handle("POST /admin/projects", a(s.adminCreateProject))
	mux.Handle("GET /admin/projects/{slug}", a(s.adminProject))
	mux.Handle("POST /admin/projects/{slug}/rename", a(s.adminRename))
	mux.Handle("POST /admin/projects/{slug}/reset-password", a(s.adminResetPassword))
	mux.Handle("POST /admin/projects/{slug}/disable", a(s.adminSetDisabled(true)))
	mux.Handle("POST /admin/projects/{slug}/enable", a(s.adminSetDisabled(false)))
	mux.Handle("POST /admin/projects/{slug}/delete", a(s.adminDelete))
	mux.Handle("POST /admin/projects/{slug}/smtp-credentials", a(s.adminCreateCred))
	mux.Handle("POST /admin/projects/{slug}/smtp-credentials/{id}/revoke", a(s.adminRevokeCred))
}

// ---- middleware ----

// adminIPGuard hides the admin from callers outside MAILINB_ADMIN_ALLOWED_IPS.
func (s *Server) adminIPGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip := s.clientIP(r); !s.cfg.AdminIPAllowed(ip) {
			s.log.Warn("admin access from disallowed IP", "remote", ip, "path", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) adminAuthed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(adminCookie)
		if err != nil {
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		sess, err := s.store.GetAdminSession(r.Context(), c.Value)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.serverError(w, "load admin session", err)
				return
			}
			s.clearAdminCookie(w, r)
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRFToken)) != 1 {
				http.Error(w, "Invalid or missing CSRF token. Reload the page and try again.", http.StatusForbidden)
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), adminSessionKey, &sess)))
	}
}

func adminFrom(r *http.Request) *store.AdminSession {
	a, _ := r.Context().Value(adminSessionKey).(*store.AdminSession)
	return a
}

func (s *Server) clearAdminCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: adminCookie, Value: "", Path: "/admin", MaxAge: -1,
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode})
}

// adminPage returns page data with the admin chrome filled in.
func (s *Server) adminPage(r *http.Request) *pageData {
	a := adminFrom(r)
	return &pageData{Admin: true, AdminUser: a.Username, CSRF: a.CSRFToken,
		SMTPHost: s.cfg.SMTPHostname, SMTPPort: s.cfg.SMTPPublicPort, SMTPTLS: s.cfg.SMTPTLSCert != ""}
}

func (s *Server) audit(r *http.Request, action, project string, extra ...any) {
	args := append([]any{"admin", adminFrom(r).Username, "action", action, "project", project, "remote", s.clientIP(r)}, extra...)
	s.log.Info("admin action", args...)
}

// ---- login ----

func (s *Server) adminLoginPage(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(adminCookie); err == nil {
		if _, err := s.store.GetAdminSession(r.Context(), c.Value); err == nil {
			http.Redirect(w, r, "/admin", http.StatusSeeOther)
			return
		}
	}
	s.render(w, http.StatusOK, "admin_login", &pageData{})
}

func (s *Server) adminLoginSubmit(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	key := "admin:" + s.clientIP(r)
	if !s.limiter.Allowed(key) {
		s.render(w, http.StatusTooManyRequests, "admin_login",
			&pageData{Username: username, Error: "Too many failed attempts. Try again later."})
		return
	}
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(s.cfg.AdminUsername)) == 1
	passOK := auth.VerifyPassword(password, s.adminHash) // always runs: no timing hint about the username
	if !userOK || !passOK {
		s.limiter.Fail(key)
		s.log.Warn("admin login failed", "username", username, "remote", s.clientIP(r))
		s.render(w, http.StatusUnauthorized, "admin_login", &pageData{Username: username, Error: loginFailedMsg})
		return
	}
	s.limiter.Success(key)
	token, sess, err := s.store.CreateAdminSession(r.Context(), username, s.cfg.AdminSessionTTL)
	if err != nil {
		s.serverError(w, "create admin session", err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: adminCookie, Value: token, Path: "/admin", Expires: sess.ExpiresAt,
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode})
	s.log.Info("admin login", "admin", username, "remote", s.clientIP(r))
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) adminLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(adminCookie); err == nil {
		if err := s.store.DeleteAdminSession(r.Context(), c.Value); err != nil {
			s.log.Error("delete admin session", "err", err)
		}
	}
	s.clearAdminCookie(w, r)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

// ---- projects ----

func (s *Server) adminProjects(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListProjects(r.Context())
	if err != nil {
		s.serverError(w, "list projects", err)
		return
	}
	d := s.adminPage(r)
	d.Projects = list
	d.Notice = adminNotices[r.URL.Query().Get("done")]
	s.render(w, http.StatusOK, "admin_projects", d)
}

func (s *Server) adminNewProjectPage(w http.ResponseWriter, r *http.Request) {
	d := s.adminPage(r)
	d.Form = map[string]string{}
	s.render(w, http.StatusOK, "admin_project_new", d)
}

func (s *Server) adminCreateProject(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{
		"slug":     r.PostFormValue("slug"),
		"name":     r.PostFormValue("name"),
		"web_user": r.PostFormValue("web_user"),
	}
	created, err := s.projects.CreateProject(r.Context(), form["slug"], form["name"], form["web_user"], r.PostFormValue("web_password"))
	if err != nil {
		if projects.IsValidation(err) {
			d := s.adminPage(r)
			d.Form, d.Error = form, err.Error()
			s.render(w, http.StatusUnprocessableEntity, "admin_project_new", d)
			return
		}
		s.serverError(w, "create project", err)
		return
	}
	p := created.Project
	s.audit(r, "project.create", p.Slug)

	d := s.adminPage(r)
	d.Target = &p
	d.Notice = "Project created. Share the webmail login with the project's members."
	d.Secrets = []secret{{Label: "Webmail URL", Value: s.baseURL(r) + "/login"}, {Label: "Web username", Value: p.WebUsername}}
	if created.WebPassword != "" {
		d.Secrets = append(d.Secrets, secret{Label: "Web password", Value: created.WebPassword, Secret: true})
	} else {
		d.Secrets = append(d.Secrets, secret{Label: "Web password", Value: "(the password you entered)"})
	}
	s.render(w, http.StatusOK, "admin_secret", d)
}

// loadTarget loads the project named in the URL, writing a 404 when missing.
func (s *Server) loadTarget(w http.ResponseWriter, r *http.Request) (*store.Project, bool) {
	p, err := s.store.ProjectStatsBySlug(r.Context(), r.PathValue("slug"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil, false
	}
	if err != nil {
		s.serverError(w, "load project", err)
		return nil, false
	}
	return &p, true
}

func (s *Server) adminProject(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	s.renderProject(w, r, p, http.StatusOK, adminNotices[r.URL.Query().Get("done")], "")
}

func (s *Server) renderProject(w http.ResponseWriter, r *http.Request, p *store.Project, status int, notice, errMsg string) {
	creds, err := s.store.ListSMTPCredentials(r.Context(), p.ID)
	if err != nil {
		s.serverError(w, "list credentials", err)
		return
	}
	d := s.adminPage(r)
	d.Target, d.Creds, d.Notice, d.Error = p, creds, notice, errMsg
	s.render(w, status, "admin_project", d)
}

func projectURL(slug, done string) string {
	u := "/admin/projects/" + url.PathEscape(slug)
	if done != "" {
		u += "?done=" + done
	}
	return u
}

func (s *Server) adminRename(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	if err := s.projects.RenameProject(r.Context(), p.ID, r.PostFormValue("name")); err != nil {
		if projects.IsValidation(err) {
			s.renderProject(w, r, p, http.StatusUnprocessableEntity, "", err.Error())
			return
		}
		s.serverError(w, "rename project", err)
		return
	}
	s.audit(r, "project.rename", p.Slug)
	http.Redirect(w, r, projectURL(p.Slug, "renamed"), http.StatusSeeOther)
}

func (s *Server) adminResetPassword(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	pass, err := s.projects.ResetWebPassword(r.Context(), p.ID, r.PostFormValue("web_password"))
	if err != nil {
		if projects.IsValidation(err) {
			s.renderProject(w, r, p, http.StatusUnprocessableEntity, "", err.Error())
			return
		}
		s.serverError(w, "reset web password", err)
		return
	}
	s.audit(r, "project.reset_web_password", p.Slug)
	d := s.adminPage(r)
	d.Target = p
	d.Notice = "Web password reset. All members were signed out."
	d.Secrets = []secret{{Label: "Web username", Value: p.WebUsername}}
	if pass != "" {
		d.Secrets = append(d.Secrets, secret{Label: "Web password", Value: pass, Secret: true})
	} else {
		d.Secrets = append(d.Secrets, secret{Label: "Web password", Value: "(the password you entered)"})
	}
	s.render(w, http.StatusOK, "admin_secret", d)
}

func (s *Server) adminSetDisabled(disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.loadTarget(w, r)
		if !ok {
			return
		}
		if err := s.store.SetProjectDisabled(r.Context(), p.ID, disabled); err != nil {
			s.serverError(w, "set project disabled", err)
			return
		}
		action, done := "project.enable", "enabled"
		if disabled {
			action, done = "project.disable", "disabled"
		}
		s.audit(r, action, p.Slug)
		http.Redirect(w, r, projectURL(p.Slug, done), http.StatusSeeOther)
	}
}

func (s *Server) adminDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	if strings.TrimSpace(r.PostFormValue("confirm")) != p.Slug {
		s.renderProject(w, r, p, http.StatusUnprocessableEntity, "",
			"To delete the project, type its slug exactly into the confirmation box.")
		return
	}
	if err := s.store.DeleteProject(r.Context(), p.ID); err != nil {
		s.serverError(w, "delete project", err)
		return
	}
	s.audit(r, "project.delete", p.Slug, "messages", p.MessageCount)
	http.Redirect(w, r, "/admin?done=deleted", http.StatusSeeOther)
}

func (s *Server) adminCreateCred(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	cred, pass, err := s.projects.CreateSMTPCredential(r.Context(), *p, r.PostFormValue("label"))
	if err != nil {
		if projects.IsValidation(err) {
			s.renderProject(w, r, p, http.StatusUnprocessableEntity, "", err.Error())
			return
		}
		s.serverError(w, "create SMTP credential", err)
		return
	}
	s.audit(r, "smtp_credential.create", p.Slug, "username", cred.Username)
	d := s.adminPage(r)
	d.Target = p
	d.Notice = "SMTP credential created. Put these settings into the application's mail configuration."
	encryption := "None"
	if d.SMTPTLS {
		encryption = "STARTTLS"
	}
	d.Secrets = []secret{
		{Label: "Host", Value: d.SMTPHost},
		{Label: "Port", Value: d.SMTPPort},
		{Label: "Username", Value: cred.Username},
		{Label: "Password", Value: pass, Secret: true},
		{Label: "Authentication", Value: "PLAIN or LOGIN"},
		{Label: "Encryption", Value: encryption},
	}
	s.render(w, http.StatusOK, "admin_secret", d)
}

func (s *Server) adminRevokeCred(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.store.RevokeSMTPCredentialByID(r.Context(), p.ID, id); errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, "revoke SMTP credential", err)
		return
	}
	s.audit(r, "smtp_credential.revoke", p.Slug, "credential_id", id)
	http.Redirect(w, r, projectURL(p.Slug, "revoked"), http.StatusSeeOther)
}

// baseURL is the externally visible origin, for links shown to the admin.
func (s *Server) baseURL(r *http.Request) string {
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
