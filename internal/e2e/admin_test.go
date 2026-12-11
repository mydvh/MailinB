package e2e

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

const adminPass = "admin-test-password-1"

var (
	secretRe   = regexp.MustCompile(`<code class="secret">([^<]+)</code>`)
	smtpUserRe = regexp.MustCompile(`<dt>Username</dt>\s*<dd><code>([^<]+)</code>`)
	credIDRe   = regexp.MustCompile(`/smtp-credentials/(\d+)/revoke`)
)

func setupAdmin(t *testing.T, extraEnv map[string]string) *env {
	t.Helper()
	t.Setenv("MAILINB_ADMIN_PASSWORD", adminPass)
	for k, v := range extraEnv {
		t.Setenv(k, v)
	}
	return setup(t)
}

func newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func post(t *testing.T, c *http.Client, u string, v url.Values) (int, string, string) {
	t.Helper()
	resp, err := c.PostForm(u, v)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Request.URL.Path
}

func (e *env) adminLogin(t *testing.T) *http.Client {
	t.Helper()
	c := newClient()
	code, _, path := post(t, c, e.web.URL+"/admin/login", url.Values{"username": {"admin"}, "password": {adminPass}})
	if code != http.StatusOK || path != "/admin" {
		t.Fatalf("admin login: %d at %s", code, path)
	}
	return c
}

func adminCSRF(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	_, page := get(t, c, base+"/admin")
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token on admin page")
	}
	return m[1]
}

func TestAdminDisabledWithoutPassword(t *testing.T) {
	e := setup(t)
	if code, _ := get(t, newClient(), e.web.URL+"/admin/login"); code != http.StatusNotFound {
		t.Fatalf("admin without password: want 404, got %d", code)
	}
}

func TestAdminLoginRejectsWrongPassword(t *testing.T) {
	e := setupAdmin(t, nil)
	code, _, _ := post(t, newClient(), e.web.URL+"/admin/login", url.Values{"username": {"admin"}, "password": {"wrong-password-x"}})
	if code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", code)
	}
	code, _, _ = post(t, newClient(), e.web.URL+"/admin/login", url.Values{"username": {"root"}, "password": {adminPass}})
	if code != http.StatusUnauthorized {
		t.Fatalf("wrong username: want 401, got %d", code)
	}
}

func TestAdminRequiresAdminSessionAndCSRF(t *testing.T) {
	e := setupAdmin(t, nil)
	webPass, _, _ := e.project(t, "alpha")

	// A project member's session does not open the admin.
	member := e.login(t, "alpha", webPass)
	_, page := get(t, member, e.web.URL+"/admin")
	if !strings.Contains(page, `action="/admin/login"`) {
		t.Fatal("project session reached the admin")
	}

	admin := e.adminLogin(t)
	code, _, _ := post(t, admin, e.web.URL+"/admin/projects", url.Values{"slug": {"beta"}})
	if code != http.StatusForbidden {
		t.Fatalf("create without CSRF: want 403, got %d", code)
	}
}

func TestAdminProjectLifecycle(t *testing.T) {
	e := setupAdmin(t, nil)
	admin := e.adminLogin(t)
	base := e.web.URL
	tok := adminCSRF(t, admin, base)

	// Validation errors are shown, and reserved slugs refused.
	code, page, _ := post(t, admin, base+"/admin/projects", url.Values{"csrf": {tok}, "slug": {"new"}})
	if code != http.StatusUnprocessableEntity || !strings.Contains(page, "Slug must be") {
		t.Fatalf("reserved slug: %d", code)
	}

	// Create with a generated password.
	code, page, _ = post(t, admin, base+"/admin/projects", url.Values{"csrf": {tok}, "slug": {"shop"}, "name": {"Shop QA"}})
	m := secretRe.FindStringSubmatch(page)
	if code != http.StatusOK || m == nil {
		t.Fatalf("create project: %d, password shown: %v", code, m != nil)
	}
	webPass := m[1]
	member := e.login(t, "shop", webPass)

	// SMTP credential created in the admin works for sending.
	_, page, _ = post(t, admin, base+"/admin/projects/shop/smtp-credentials", url.Values{"csrf": {tok}, "label": {"staging"}})
	um, pm := smtpUserRe.FindStringSubmatch(page), secretRe.FindStringSubmatch(page)
	if um == nil || pm == nil {
		t.Fatal("SMTP credential not shown")
	}
	if err := e.send(um[1], pm[1], "app@shop.test", []string{"qa@shop.test"}, mailA); err != nil {
		t.Fatalf("send with admin-created credential: %v", err)
	}
	if _, inbox := get(t, member, base+"/inbox"); !strings.Contains(inbox, "qa@shop.test") {
		t.Fatal("mail not visible to the project")
	}

	// Project page shows stats and the credential.
	_, page = get(t, admin, base+"/admin/projects/shop")
	if !strings.Contains(page, "Shop QA") || !strings.Contains(page, um[1]) {
		t.Fatal("project page incomplete")
	}

	// Rename.
	post(t, admin, base+"/admin/projects/shop/rename", url.Values{"csrf": {tok}, "name": {"Shop Staging"}})
	if _, list := get(t, admin, base+"/admin"); !strings.Contains(list, "Shop Staging") {
		t.Fatal("rename not applied")
	}

	// Disable signs members out and blocks SMTP; enable restores login.
	post(t, admin, base+"/admin/projects/shop/disable", url.Values{"csrf": {tok}})
	if _, p := get(t, member, base+"/inbox"); !strings.Contains(p, `action="/login"`) {
		t.Fatal("member still signed in after disable")
	}
	if err := e.send(um[1], pm[1], "app@shop.test", []string{"qa@shop.test"}, mailA); !isCode(err, 535) {
		t.Fatalf("send to disabled project: want 535, got %v", err)
	}
	post(t, admin, base+"/admin/projects/shop/enable", url.Values{"csrf": {tok}})
	member = e.login(t, "shop", webPass)

	// Revoke the credential.
	idm := credIDRe.FindStringSubmatch(page)
	if idm == nil {
		t.Fatal("no revoke button")
	}
	post(t, admin, base+"/admin/projects/shop/smtp-credentials/"+idm[1]+"/revoke", url.Values{"csrf": {tok}})
	if err := e.send(um[1], pm[1], "app@shop.test", []string{"qa@shop.test"}, mailA); !isCode(err, 535) {
		t.Fatalf("send with revoked credential: want 535, got %v", err)
	}

	// Reset the web password: old password stops working.
	_, page, _ = post(t, admin, base+"/admin/projects/shop/reset-password", url.Values{"csrf": {tok}})
	nm := secretRe.FindStringSubmatch(page)
	if nm == nil || nm[1] == webPass {
		t.Fatal("no new password shown")
	}
	if code, _, _ := post(t, newClient(), base+"/login", url.Values{"username": {"shop"}, "password": {webPass}}); code != http.StatusUnauthorized {
		t.Fatalf("old password after reset: want 401, got %d", code)
	}
	e.login(t, "shop", nm[1])

	// Delete needs the slug typed in.
	if code, _, _ := post(t, admin, base+"/admin/projects/shop/delete", url.Values{"csrf": {tok}, "confirm": {"nope"}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("delete without confirmation: want 422, got %d", code)
	}
	if _, _, path := post(t, admin, base+"/admin/projects/shop/delete", url.Values{"csrf": {tok}, "confirm": {"shop"}}); path != "/admin" {
		t.Fatalf("delete: ended at %s", path)
	}
	if code, _ := get(t, admin, base+"/admin/projects/shop"); code != http.StatusNotFound {
		t.Fatalf("deleted project page: want 404, got %d", code)
	}
}

func TestAdminIPAllowlist(t *testing.T) {
	e := setupAdmin(t, map[string]string{
		"MAILINB_ADMIN_ALLOWED_IPS": "10.0.0.0/8",
		"MAILINB_TRUST_PROXY":       "true",
	})
	get := func(xff string) int {
		req, _ := http.NewRequest(http.MethodGet, e.web.URL+"/admin/login", nil)
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(""); code != http.StatusNotFound {
		t.Fatalf("direct 127.0.0.1: want 404, got %d", code)
	}
	// A client-supplied first entry must not be trusted; the proxy's (last) entry decides.
	if code := get("10.1.2.3, 203.0.113.9"); code != http.StatusNotFound {
		t.Fatalf("forged X-Forwarded-For: want 404, got %d", code)
	}
	if code := get("203.0.113.9, 10.1.2.3"); code != http.StatusOK {
		t.Fatalf("allowed client via proxy: want 200, got %d", code)
	}
}
