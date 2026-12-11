// Package e2e runs the SMTP server and the webmail together against a temp store.
package e2e

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/smtp"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/config"
	"github.com/mydvh/MailinB/internal/smtpd"
	"github.com/mydvh/MailinB/internal/store"
	"github.com/mydvh/MailinB/internal/web"
)

type env struct {
	st       *store.Store
	smtpAddr string
	web      *httptest.Server
}

func setup(t *testing.T) *env {
	t.Helper()
	t.Setenv("MAILINB_DATA_DIR", t.TempDir())
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(context.Background(), cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	srv, err := smtpd.New(cfg, st, auth.NewLimiter(5, time.Minute), log)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	w, err := web.New(cfg, st, auth.NewLimiter(5, time.Minute), log, "test")
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(w.Handler())
	t.Cleanup(hs.Close)
	return &env{st: st, smtpAddr: l.Addr().String(), web: hs}
}

// project creates a project with a web login and one SMTP credential.
func (e *env) project(t *testing.T, slug string) (webPass, smtpUser, smtpPass string) {
	t.Helper()
	ctx := context.Background()
	webPass, smtpPass = slug+"-web-password", slug+"-smtp-password"
	wh, _ := auth.HashPassword(webPass)
	p, err := e.st.CreateProject(ctx, slug, strings.ToUpper(slug), slug, wh)
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := auth.HashPassword(smtpPass)
	smtpUser = slug + "-smtp"
	if _, err := e.st.CreateSMTPCredential(ctx, p.ID, smtpUser, sh, "test"); err != nil {
		t.Fatal(err)
	}
	return
}

func (e *env) send(user, pass, from string, to []string, body string) error {
	host, _, _ := net.SplitHostPort(e.smtpAddr)
	var a smtp.Auth
	if user != "" {
		a = smtp.PlainAuth("", user, pass, host)
	}
	return smtp.SendMail(e.smtpAddr, a, from, to, []byte(body))
}

func (e *env) login(t *testing.T, user, pass string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	resp, err := c.PostForm(e.web.URL+"/login", url.Values{"username": {user}, "password": {pass}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/inbox" {
		t.Fatalf("login %s: status %d at %s", user, resp.StatusCode, resp.Request.URL.Path)
	}
	return c
}

func get(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const mailA = "From: App A <noreply@a.test>\r\nTo: alice@a.test\r\nSubject: Welcome to A\r\n" +
	"MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello <b>Alice</b><script>alert(1)</script></p>\r\n"
const mailB = "From: App B <noreply@b.test>\r\nTo: bob@b.test\r\nSubject: Secret of B\r\n\r\nOTP 123456\r\n"

func TestSMTPRequiresAuth(t *testing.T) {
	e := setup(t)
	e.project(t, "alpha")
	err := e.send("", "", "x@a.test", []string{"alice@a.test"}, mailA)
	if !isCode(err, 530) {
		t.Fatalf("unauthenticated send: want 530, got %v", err)
	}
	if err := e.send("alpha-smtp", "wrong-password", "x@a.test", []string{"alice@a.test"}, mailA); !isCode(err, 535) {
		t.Fatalf("bad password: want 535, got %v", err)
	}
}

func TestEndToEndIsolation(t *testing.T) {
	e := setup(t)
	aWeb, aUser, aPass := e.project(t, "alpha")
	bWeb, bUser, bPass := e.project(t, "beta")

	if err := e.send(aUser, aPass, "noreply@a.test", []string{"alice@a.test"}, mailA); err != nil {
		t.Fatalf("send A: %v", err)
	}
	if err := e.send(bUser, bPass, "noreply@b.test", []string{"bob@b.test"}, mailB); err != nil {
		t.Fatalf("send B: %v", err)
	}

	ca := e.login(t, "alpha", aWeb)
	cb := e.login(t, "beta", bWeb)

	_, inboxA := get(t, ca, e.web.URL+"/inbox")
	if !strings.Contains(inboxA, "alice@a.test") || !strings.Contains(inboxA, "Welcome to A") {
		t.Fatal("project A does not see its own mail")
	}
	if strings.Contains(inboxA, "bob@b.test") || strings.Contains(inboxA, "Secret of B") {
		t.Fatal("project A sees project B's mail")
	}
	_, inboxB := get(t, cb, e.web.URL+"/inbox?mailbox=alice%40a.test")
	if strings.Contains(inboxB, "Welcome to A") {
		t.Fatal("project B sees project A's mailbox")
	}

	// Find A's message ID and try it from B's session.
	id := regexp.MustCompile(`/messages/([0-9a-f]{32})`).FindStringSubmatch(inboxA)
	if id == nil {
		t.Fatal("no message link in A's inbox")
	}
	for _, path := range []string{"", "/raw", "/body.html", "/parts/0"} {
		if code, _ := get(t, cb, e.web.URL+"/messages/"+id[1]+path); code != http.StatusNotFound {
			t.Fatalf("project B GET %s: want 404, got %d", path, code)
		}
	}
	resp, err := cb.PostForm(e.web.URL+"/messages/"+id[1]+"/delete", url.Values{"csrf": {csrf(t, cb, e.web.URL)}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("project B delete of A's message: want 404, got %d", resp.StatusCode)
	}

	// A can read it; the HTML body is served with a sandbox CSP.
	if code, page := get(t, ca, e.web.URL+"/messages/"+id[1]); code != 200 || !strings.Contains(page, "Welcome to A") {
		t.Fatalf("project A message view: %d", code)
	}
	r, err := ca.Get(e.web.URL + "/messages/" + id[1] + "/body.html")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if csp := r.Header.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "sandbox") {
		t.Fatalf("HTML body CSP: %q", csp)
	}
}

func TestCSRFRequired(t *testing.T) {
	e := setup(t)
	aWeb, aUser, aPass := e.project(t, "alpha")
	if err := e.send(aUser, aPass, "noreply@a.test", []string{"alice@a.test"}, mailA); err != nil {
		t.Fatal(err)
	}
	c := e.login(t, "alpha", aWeb)
	resp, err := c.PostForm(e.web.URL+"/mailbox/delete", url.Values{"mailbox": {""}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("delete without CSRF: want 403, got %d", resp.StatusCode)
	}
	resp, err = c.PostForm(e.web.URL+"/mailbox/delete", url.Values{"mailbox": {""}, "csrf": {csrf(t, c, e.web.URL)}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	_, inbox := get(t, c, e.web.URL+"/inbox")
	if strings.Contains(inbox, "Welcome to A") {
		t.Fatal("delete all with CSRF did not delete")
	}
}

func TestLoginRejectsWrongPassword(t *testing.T) {
	e := setup(t)
	e.project(t, "alpha")
	resp, err := http.PostForm(e.web.URL+"/login", url.Values{"username": {"alpha"}, "password": {"nope"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", resp.StatusCode)
	}
	if code, _ := get(t, http.DefaultClient, e.web.URL+"/inbox"); code != 200 {
		// redirected to the login page
		t.Fatalf("unauthenticated inbox: %d", code)
	}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrf(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	_, page := get(t, c, base+"/inbox")
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token in page")
	}
	return m[1]
}

// isCode checks the SMTP reply code of an error returned by net/smtp.
func isCode(err error, code int) bool {
	var tpErr *textproto.Error
	return errors.As(err, &tpErr) && tpErr.Code == code
}

// TestAuthLogin drives AUTH LOGIN by hand (net/smtp only implements PLAIN and CRAM-MD5).
func TestAuthLogin(t *testing.T) {
	e := setup(t)
	_, user, pass := e.project(t, "alpha")
	conn, err := textproto.Dial("tcp", e.smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	step := func(cmd string, want int) {
		t.Helper()
		if cmd != "" {
			if err := conn.PrintfLine("%s", cmd); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := conn.ReadResponse(want); err != nil {
			t.Fatalf("%q: %v", cmd, err)
		}
	}
	step("", 220)
	step("EHLO test", 250)
	step("AUTH LOGIN", 334)
	step(b64(user), 334)
	step(b64(pass), 235)
	step("MAIL FROM:<app@a.test>", 250)
	step("RCPT TO:<login@a.test>", 250)
	step("DATA", 354)
	step("Subject: via LOGIN\r\n\r\nhello\r\n.", 250)
	step("QUIT", 221)

	p, _ := e.st.ProjectBySlug(context.Background(), "alpha")
	boxes, err := e.st.ListMailboxes(context.Background(), p.ID)
	if err != nil || len(boxes) != 1 || boxes[0].Address != "login@a.test" {
		t.Fatalf("mailboxes after AUTH LOGIN: %+v %v", boxes, err)
	}
}

// TestBrowserOriginHeader covers what browsers send on form posts: an Origin
// header, which must match the host, and a referrer policy that keeps it real.
func TestBrowserOriginHeader(t *testing.T) {
	e := setup(t)
	webPass, _, _ := e.project(t, "alpha")

	loginWithOrigin := func(origin string) (int, string) {
		form := url.Values{"username": {"alpha"}, "password": {webPass}}
		req, _ := http.NewRequest(http.MethodPost, e.web.URL+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		jar, _ := cookiejar.New(nil)
		resp, err := (&http.Client{Jar: jar}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Request.URL.Path
	}
	if code, path := loginWithOrigin(e.web.URL); code != http.StatusOK || path != "/inbox" {
		t.Fatalf("same-origin login: %d at %s", code, path)
	}
	if code, _ := loginWithOrigin("https://evil.example"); code != http.StatusForbidden {
		t.Fatalf("cross-origin login: want 403, got %d", code)
	}

	resp, err := http.Get(e.web.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// "no-referrer" makes browsers send "Origin: null" on same-origin POSTs.
	if rp := resp.Header.Get("Referrer-Policy"); rp == "no-referrer" || rp == "" {
		t.Fatalf("Referrer-Policy %q breaks browser form posts", rp)
	}
}
