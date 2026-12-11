package e2e

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func tinyPNG(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 3, 3))); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

// mediaMail has an HTML body with a remote image and an inline (cid) logo, plus
// three attachments: a PNG photo, an SVG carrying a script, and a PDF.
func mediaMail(t *testing.T) string {
	img := tinyPNG(t)
	svg := base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	pdf := base64.StdEncoding.EncodeToString([]byte("%PDF-1.4 fake"))
	lines := []string{
		"From: App <app@a.test>", "To: media@a.test", "Subject: Media test", "MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="MIX"`, "",
		"--MIX", `Content-Type: multipart/related; boundary="REL"`, "",
		"--REL", "Content-Type: text/html; charset=utf-8", "",
		`<p>Hi <img src="cid:logo@a"> <img src="https://tracker.example/open.gif"></p>`,
		"--REL", "Content-Type: image/png", "Content-Transfer-Encoding: base64", "Content-ID: <logo@a>",
		`Content-Disposition: inline; filename="logo.png"`, "", img,
		"--REL--",
		"--MIX", "Content-Type: image/png", "Content-Transfer-Encoding: base64",
		`Content-Disposition: attachment; filename="photo.png"`, "", img,
		"--MIX", "Content-Type: image/svg+xml", "Content-Transfer-Encoding: base64",
		`Content-Disposition: attachment; filename="evil.svg"`, "", svg,
		"--MIX", "Content-Type: application/pdf", "Content-Transfer-Encoding: base64",
		`Content-Disposition: attachment; filename="report.pdf"`, "", pdf,
		"--MIX--", "",
	}
	return strings.Join(lines, "\r\n")
}

func partIndex(t *testing.T, page, name string) string {
	t.Helper()
	m := regexp.MustCompile(`/parts/(\d+)">` + regexp.QuoteMeta(name) + `<`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no download link for %s", name)
	}
	return m[1]
}

func TestImagePreviewsAndRemoteImages(t *testing.T) {
	e := setup(t)
	webPass, user, pass := e.project(t, "alpha")
	otherPass, _, _ := e.project(t, "beta")
	if err := e.send(user, pass, "app@a.test", []string{"media@a.test"}, mediaMail(t)); err != nil {
		t.Fatal(err)
	}
	c := e.login(t, "alpha", webPass)
	_, inbox := get(t, c, e.web.URL+"/inbox")
	id := regexp.MustCompile(`/messages/([0-9a-f]{32})`).FindStringSubmatch(inbox)
	if id == nil {
		t.Fatal("message not in inbox")
	}
	msg := e.web.URL + "/messages/" + id[1]

	_, page := get(t, c, msg)
	photo, svg, pdf := partIndex(t, page, "photo.png"), partIndex(t, page, "evil.svg"), partIndex(t, page, "report.pdf")

	// Only the attached photo gets a preview: the cid logo is shown inside the HTML,
	// and SVG/PDF are download-only.
	previews := regexp.MustCompile(`<img src="/messages/[0-9a-f]+/parts/(\d+)/preview"`).FindAllStringSubmatch(page, -1)
	if len(previews) != 1 || previews[0][1] != photo {
		t.Fatalf("previews: %v, want only part %s", previews, photo)
	}

	resp, err := c.Get(msg + "/parts/" + photo + "/preview")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/png" ||
		!strings.HasPrefix(resp.Header.Get("Content-Disposition"), "inline") ||
		!strings.HasPrefix(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("photo preview: %d %q %q %q", resp.StatusCode, resp.Header.Get("Content-Type"),
			resp.Header.Get("Content-Disposition"), resp.Header.Get("Content-Security-Policy"))
	}
	for _, idx := range []string{svg, pdf} {
		if code, _ := get(t, c, msg+"/parts/"+idx+"/preview"); code != http.StatusNotFound {
			t.Fatalf("preview of part %s: want 404, got %d", idx, code)
		}
	}

	// Another project cannot preview it.
	other := e.login(t, "beta", otherPass)
	if code, _ := get(t, other, msg+"/parts/"+photo+"/preview"); code != http.StatusNotFound {
		t.Fatalf("cross-project preview: want 404, got %d", code)
	}

	// Remote images: blocked by default, offered as an opt-in, allowed with ?remote=1.
	if !strings.Contains(page, "Load remote images") || strings.Contains(page, "body.html?remote=1") {
		t.Fatal("remote images should be blocked with an opt-in link")
	}
	cspOf := func(u string) string {
		r, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.Header.Get("Content-Security-Policy")
	}
	if csp := cspOf(msg + "/body.html"); strings.Contains(csp, "https:") {
		t.Fatalf("default HTML CSP allows remote content: %s", csp)
	}
	if csp := cspOf(msg + "/body.html?remote=1"); !strings.Contains(csp, "img-src data: https:") || strings.Contains(csp, "script-src") {
		t.Fatalf("remote HTML CSP: %s", csp)
	}
	_, page = get(t, c, msg+"?view=html&remote=1")
	if !strings.Contains(page, "body.html?remote=1") || !strings.Contains(page, "Block them again") {
		t.Fatal("opt-in view does not load remote images")
	}
}
