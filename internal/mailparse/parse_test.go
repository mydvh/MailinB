package mailparse

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"strings"
	"testing"
)

func pngBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPreviewType(t *testing.T) {
	if got := PreviewType(pngBytes(t)); got != "image/png" {
		t.Fatalf("png: got %q", got)
	}
	svg := []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	if got := PreviewType(svg); got != "" {
		t.Fatalf("svg must not be previewable, got %q", got)
	}
	if got := PreviewType([]byte("%PDF-1.7 ...")); got != "" {
		t.Fatalf("pdf must not be previewable, got %q", got)
	}
	if got := PreviewType(nil); got != "" {
		t.Fatalf("empty: got %q", got)
	}
}

func TestHasRemoteContent(t *testing.T) {
	remote := []string{
		`<img src="https://tracker.example/p.gif">`,
		`<img src='http://x.example/a.png'>`,
		`<img src=//cdn.example/a.png>`,
		`<td background="https://x.example/bg.jpg">`,
		`<div style="background:url('https://x.example/bg.png')">`,
		`<div style="background-image: url(//x.example/bg.png)">`,
	}
	for _, h := range remote {
		if !HasRemoteContent(h) {
			t.Errorf("not detected: %s", h)
		}
	}
	local := []string{
		`<img src="data:image/png;base64,AAAA">`,
		`<img src="cid:logo">`,
		`<a href="https://example.com">link</a>`,
		`<p>see https://example.com</p>`,
	}
	for _, h := range local {
		if HasRemoteContent(h) {
			t.Errorf("false positive: %s", h)
		}
	}
}

func TestEmbeddedPartsAreMarked(t *testing.T) {
	img := base64.StdEncoding.EncodeToString(pngBytes(t))
	raw := strings.Join([]string{
		"Subject: x", "MIME-Version: 1.0", `Content-Type: multipart/mixed; boundary="B"`, "",
		"--B", "Content-Type: text/html", "", `<img src="cid:logo@x">`,
		// Marked as an attachment, but referenced by the HTML.
		"--B", "Content-Type: image/png", "Content-Transfer-Encoding: base64", "Content-ID: <logo@x>",
		`Content-Disposition: attachment; filename="logo.png"`, "", img,
		"--B", "Content-Type: image/png", "Content-Transfer-Encoding: base64",
		`Content-Disposition: attachment; filename="photo.png"`, "", img,
		"--B--", "",
	}, "\r\n")
	p, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, part := range p.Parts {
		got[part.FileName] = part.Embedded
	}
	if !got["logo.png"] || got["photo.png"] {
		t.Fatalf("embedded flags: %v", got)
	}
	if strings.Contains(p.HTML, "cid:") {
		t.Fatal("cid reference not rewritten")
	}
}
