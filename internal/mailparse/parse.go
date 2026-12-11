// Package mailparse extracts what MailinB shows from raw RFC 5322 messages.
package mailparse

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jhillyerd/enmime"
)

// Summary is stored with each message for listing and searching.
type Summary struct {
	MessageID   string
	From        string
	To          string
	Cc          string
	Subject     string
	Snippet     string
	Attachments int
}

// Part is an attachment or inline part.
type Part struct {
	Index       int
	FileName    string
	ContentType string
	ContentID   string
	Inline      bool
	Size        int
	Content     []byte
	// Embedded is set when the HTML body references the part through cid:.
	Embedded bool
	// PreviewType is the sniffed raster image type when the part is safe to show
	// inline in the browser (never SVG, which can carry scripts); empty otherwise.
	PreviewType string
}

// previewTypes are the image types the webmail renders inline. The type is
// sniffed from the bytes, not taken from the (sender-controlled) header.
var previewTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true,
	"image/webp": true, "image/bmp": true, "image/x-icon": true,
}

// PreviewType returns the sniffed image type of content if it may be previewed.
func PreviewType(content []byte) string {
	if len(content) == 0 {
		return ""
	}
	if t := http.DetectContentType(content); previewTypes[t] {
		return t
	}
	return ""
}

var remoteRe = regexp.MustCompile(`(?i)(?:\b(?:src|background|poster)\s*=\s*["']?\s*|url\(\s*["']?\s*)(?:https?:)?//`)

// HasRemoteContent reports whether HTML references images or other resources on the Internet.
func HasRemoteContent(html string) bool { return remoteRe.MatchString(html) }

// Parsed is the full view of a message.
type Parsed struct {
	Subject string
	From    string
	To      string
	Cc      string
	ReplyTo string
	Date    time.Time
	Text    string
	HTML    string // inline images rewritten to data: URIs
	Header  string // raw header block
	Parts   []Part
	Errors  []string
}

// Summarize extracts listing metadata. It never fails: unparseable mail still gets stored.
func Summarize(raw []byte) Summary {
	env, err := enmime.ReadEnvelope(bytes.NewReader(raw))
	if err != nil {
		s := Summary{Subject: "(unparseable message)"}
		if msg, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
			s.Subject = msg.Header.Get("Subject")
			s.From = msg.Header.Get("From")
			s.To = msg.Header.Get("To")
			s.MessageID = msg.Header.Get("Message-Id")
		}
		return s
	}
	text := env.Text
	if strings.TrimSpace(text) == "" && env.HTML != "" {
		text = stripTags(env.HTML)
	}
	return Summary{
		MessageID:   strings.Trim(env.GetHeader("Message-Id"), "<> "),
		From:        env.GetHeader("From"),
		To:          env.GetHeader("To"),
		Cc:          env.GetHeader("Cc"),
		Subject:     env.GetHeader("Subject"),
		Snippet:     snippet(text, 200),
		Attachments: len(env.Attachments),
	}
}

// Parse decodes the whole message for display.
func Parse(raw []byte) (*Parsed, error) {
	p := &Parsed{Header: RawHeader(raw)}
	env, err := enmime.ReadEnvelope(bytes.NewReader(raw))
	if err != nil {
		return p, fmt.Errorf("parse message: %w", err)
	}
	p.Subject = env.GetHeader("Subject")
	p.From = env.GetHeader("From")
	p.To = env.GetHeader("To")
	p.Cc = env.GetHeader("Cc")
	p.ReplyTo = env.GetHeader("Reply-To")
	if d, err := mail.ParseDate(env.GetHeader("Date")); err == nil {
		p.Date = d
	}
	p.Text = env.Text
	p.HTML = env.HTML
	for _, e := range env.Errors {
		p.Errors = append(p.Errors, e.Error())
	}

	add := func(ep *enmime.Part, inline bool) {
		name := ep.FileName
		if name == "" {
			name = fmt.Sprintf("part-%d", len(p.Parts)+1)
		}
		p.Parts = append(p.Parts, Part{
			Index:       len(p.Parts),
			FileName:    name,
			ContentType: ep.ContentType,
			ContentID:   strings.Trim(ep.ContentID, "<> "),
			Inline:      inline,
			Size:        len(ep.Content),
			Content:     ep.Content,
			PreviewType: PreviewType(ep.Content),
		})
	}
	for _, a := range env.Attachments {
		add(a, false)
	}
	for _, a := range env.Inlines {
		add(a, true)
	}
	for _, a := range env.OtherParts {
		add(a, true)
	}
	for i := range p.Parts {
		if cid := p.Parts[i].ContentID; cid != "" && strings.Contains(p.HTML, "cid:"+cid) {
			p.Parts[i].Embedded = true
		}
	}

	// Inline images (cid:) become data: URIs, so the sandboxed HTML view needs no extra requests.
	if p.HTML != "" {
		for _, part := range p.Parts {
			if part.ContentID == "" || !strings.HasPrefix(strings.ToLower(part.ContentType), "image/") {
				continue
			}
			uri := "data:" + part.ContentType + ";base64," + base64.StdEncoding.EncodeToString(part.Content)
			p.HTML = strings.ReplaceAll(p.HTML, "cid:"+part.ContentID, uri)
		}
	}
	return p, nil
}

// RawHeader returns the header block of a raw message.
func RawHeader(raw []byte) string {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return string(raw[:i])
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return string(raw[:i])
	}
	return string(raw)
}

var (
	tagRe   = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>|<[^>]+>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

func stripTags(html string) string { return tagRe.ReplaceAllString(html, " ") }

func snippet(text string, max int) string {
	s := strings.TrimSpace(spaceRe.ReplaceAllString(text, " "))
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}
