package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mydvh/MailinB/internal/ids"
)

// Message is the stored metadata of one trapped email.
type Message struct {
	ID           string
	ProjectID    int64
	MessageID    string
	EnvelopeFrom string
	From         string
	To           string
	Cc           string
	Subject      string
	Snippet      string
	Size         int64
	Attachments  int
	Read         bool
	BlobPath     string
	RemoteAddr   string
	ReceivedAt   time.Time
	Recipients   []string // envelope recipients (mailboxes); filled by GetMessage
}

// NewMessage is the input for SaveMessage.
type NewMessage struct {
	ProjectID        int64
	SMTPCredentialID int64
	EnvelopeFrom     string
	Recipients       []string
	RemoteAddr       string
	Raw              []byte

	MessageID   string
	From        string
	To          string
	Cc          string
	Subject     string
	Snippet     string
	Attachments int
}

// Mailbox is one recipient address in a project with its counters.
type Mailbox struct {
	Address string
	Total   int
	Unread  int
}

// MessageQuery filters ListMessages. ProjectID is mandatory.
type MessageQuery struct {
	ProjectID int64
	Mailbox   string // envelope recipient; empty = all
	Search    string // substring of subject / from / to / snippet
	Limit     int
	Offset    int
}

const messageColumns = `m.id, m.project_id, m.message_id, m.envelope_from, m.from_header, m.to_header, m.cc_header,
	m.subject, m.snippet, m.size, m.attachments, m.is_read, m.blob_path, m.remote_addr, m.received_at`

func scanMessage(r rowScanner) (Message, error) {
	var m Message
	var received int64
	err := r.Scan(&m.ID, &m.ProjectID, &m.MessageID, &m.EnvelopeFrom, &m.From, &m.To, &m.Cc,
		&m.Subject, &m.Snippet, &m.Size, &m.Attachments, &m.Read, &m.BlobPath, &m.RemoteAddr, &received)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return m, ErrNotFound
		}
		return m, err
	}
	m.ReceivedAt = fromMilli(received)
	return m, nil
}

// NormalizeAddress lowercases and trims an address so it can be used as a mailbox key.
func NormalizeAddress(addr string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(addr), "<>"))
}

// SaveMessage writes the raw message to disk and its metadata to the database.
func (s *Store) SaveMessage(ctx context.Context, in NewMessage) (Message, error) {
	if in.ProjectID == 0 {
		return Message{}, errors.New("project is required")
	}
	now := time.Now().UTC()
	id := ids.New()
	rel := path.Join(strconv.FormatInt(in.ProjectID, 10), now.Format("2006"), now.Format("01"), id+".eml")
	if err := s.writeBlob(rel, in.Raw); err != nil {
		return Message{}, fmt.Errorf("write message file: %w", err)
	}

	m := Message{ID: id, ProjectID: in.ProjectID, MessageID: in.MessageID, EnvelopeFrom: in.EnvelopeFrom,
		From: in.From, To: in.To, Cc: in.Cc, Subject: in.Subject, Snippet: in.Snippet,
		Size: int64(len(in.Raw)), Attachments: in.Attachments, BlobPath: rel, RemoteAddr: in.RemoteAddr,
		ReceivedAt: now}

	err := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var credID any
		if in.SMTPCredentialID != 0 {
			credID = in.SMTPCredentialID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO messages (id, project_id, smtp_credential_id, message_id,
			envelope_from, from_header, to_header, cc_header, subject, snippet, size, attachments, blob_path,
			remote_addr, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			m.ID, m.ProjectID, credID, m.MessageID, m.EnvelopeFrom, m.From, m.To, m.Cc, m.Subject, m.Snippet,
			m.Size, m.Attachments, m.BlobPath, m.RemoteAddr, unixMilli(now)); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, r := range in.Recipients {
			addr := NormalizeAddress(r)
			if addr == "" || seen[addr] {
				continue
			}
			seen[addr] = true
			m.Recipients = append(m.Recipients, addr)
			if _, err := tx.ExecContext(ctx, `INSERT INTO message_recipients (message_id, project_id, address)
				VALUES (?, ?, ?)`, m.ID, m.ProjectID, addr); err != nil {
				return err
			}
		}
		return tx.Commit()
	}()
	if err != nil {
		s.removeBlob(rel)
		return Message{}, err
	}
	return m, nil
}

// ListMailboxes returns the distinct recipient addresses of a project.
func (s *Store) ListMailboxes(ctx context.Context, projectID int64) ([]Mailbox, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.address, COUNT(*), SUM(CASE WHEN m.is_read = 0 THEN 1 ELSE 0 END)
		FROM message_recipients r JOIN messages m ON m.id = r.message_id
		WHERE r.project_id = ? AND m.project_id = ?
		GROUP BY r.address ORDER BY r.address`, projectID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mailbox
	for rows.Next() {
		var mb Mailbox
		if err := rows.Scan(&mb.Address, &mb.Total, &mb.Unread); err != nil {
			return nil, err
		}
		out = append(out, mb)
	}
	return out, rows.Err()
}

func (q MessageQuery) where() (string, []any) {
	clauses := []string{"m.project_id = ?"}
	args := []any{q.ProjectID}
	if q.Mailbox != "" {
		clauses = append(clauses, `EXISTS (SELECT 1 FROM message_recipients r
			WHERE r.message_id = m.id AND r.project_id = m.project_id AND r.address = ?)`)
		args = append(args, NormalizeAddress(q.Mailbox))
	}
	if s := strings.TrimSpace(q.Search); s != "" {
		like := "%" + escapeLike(s) + "%"
		clauses = append(clauses, `(m.subject LIKE ? ESCAPE '\' OR m.from_header LIKE ? ESCAPE '\'
			OR m.to_header LIKE ? ESCAPE '\' OR m.snippet LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	return strings.Join(clauses, " AND "), args
}

// ListMessages returns one page of messages, newest first, plus the total count.
func (s *Store) ListMessages(ctx context.Context, q MessageQuery) ([]Message, int, error) {
	if q.ProjectID == 0 {
		return nil, 0, errors.New("project is required")
	}
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 50
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	where, args := q.where()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages m WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+messageColumns+` FROM messages m WHERE `+where+`
		ORDER BY m.received_at DESC, m.id DESC LIMIT ? OFFSET ?`, append(args, q.Limit, q.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	return out, total, rows.Err()
}

// CountMessages returns the number of messages in a project.
func (s *Store) CountMessages(ctx context.Context, projectID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE project_id = ?`, projectID).Scan(&n)
	return n, err
}

// GetMessage returns a message of the given project, with its envelope recipients.
func (s *Store) GetMessage(ctx context.Context, projectID int64, id string) (Message, error) {
	m, err := scanMessage(s.db.QueryRowContext(ctx, `SELECT `+messageColumns+` FROM messages m
		WHERE m.project_id = ? AND m.id = ?`, projectID, id))
	if err != nil {
		return m, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT address FROM message_recipients
		WHERE message_id = ? AND project_id = ? ORDER BY address`, id, projectID)
	if err != nil {
		return m, err
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return m, err
		}
		m.Recipients = append(m.Recipients, a)
	}
	return m, rows.Err()
}

// ReadRaw returns the raw RFC 5322 bytes of a message.
func (s *Store) ReadRaw(m Message) ([]byte, error) {
	return os.ReadFile(s.blobFile(m.BlobPath))
}

// SetRead marks a message read or unread.
func (s *Store) SetRead(ctx context.Context, projectID int64, id string, read bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE messages SET is_read = ? WHERE project_id = ? AND id = ?`, read, projectID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteMessage deletes one message of a project.
func (s *Store) DeleteMessage(ctx context.Context, projectID int64, id string) error {
	var blob string
	err := s.db.QueryRowContext(ctx, `DELETE FROM messages WHERE project_id = ? AND id = ? RETURNING blob_path`,
		projectID, id).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	s.removeBlob(blob)
	return nil
}

// DeleteMessages deletes every message of a project, or only those addressed to mailbox.
func (s *Store) DeleteMessages(ctx context.Context, projectID int64, mailbox string) (int, error) {
	where, args := MessageQuery{ProjectID: projectID, Mailbox: mailbox}.where()
	return s.deleteWhere(ctx, where, args)
}

// DeleteMessagesBefore deletes messages of all projects received before cutoff.
func (s *Store) DeleteMessagesBefore(ctx context.Context, cutoff time.Time) (int, error) {
	return s.deleteWhere(ctx, `m.received_at < ?`, []any{unixMilli(cutoff)})
}

// deleteWhere deletes in batches so a large cleanup does not hold the write lock for long.
func (s *Store) deleteWhere(ctx context.Context, where string, args []any) (int, error) {
	const batch = 500
	total := 0
	for {
		rows, err := s.db.QueryContext(ctx, `DELETE FROM messages WHERE id IN (
			SELECT m.id FROM messages m WHERE `+where+` LIMIT ?) RETURNING blob_path`, append(args, batch)...)
		if err != nil {
			return total, err
		}
		var blobs []string
		for rows.Next() {
			var b string
			if err := rows.Scan(&b); err != nil {
				rows.Close()
				return total, err
			}
			blobs = append(blobs, b)
		}
		if err := rows.Close(); err != nil {
			return total, err
		}
		if err := rows.Err(); err != nil {
			return total, err
		}
		for _, b := range blobs {
			s.removeBlob(b)
		}
		total += len(blobs)
		if len(blobs) < batch {
			return total, nil
		}
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *Store) blobFile(rel string) string {
	return filepath.Join(s.blobDir, filepath.FromSlash(rel))
}

func (s *Store) writeBlob(rel string, data []byte) error {
	full := s.blobFile(rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		return err
	}
	tmp := full + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, full)
}

func (s *Store) removeBlob(rel string) {
	if rel == "" {
		return
	}
	_ = os.Remove(s.blobFile(rel))
}
