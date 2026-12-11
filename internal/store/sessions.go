package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

// Session is a signed-in webmail session of a project.
type Session struct {
	ProjectID int64
	CSRFToken string
	ExpiresAt time.Time
	Project   Project
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateSession starts a session and returns the cookie token. Only its hash is stored.
func (s *Store) CreateSession(ctx context.Context, projectID int64, ttl time.Duration) (string, Session, error) {
	token, err := randomToken()
	if err != nil {
		return "", Session{}, err
	}
	csrf, err := randomToken()
	if err != nil {
		return "", Session{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, project_id, csrf_token, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?)`, hashToken(token), projectID, csrf, unixMilli(now), unixMilli(exp)); err != nil {
		return "", Session{}, err
	}
	return token, Session{ProjectID: projectID, CSRFToken: csrf, ExpiresAt: exp}, nil
}

// GetSession returns a live session whose project is enabled.
func (s *Store) GetSession(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT s.project_id, s.csrf_token, s.expires_at, `+projectColumns+`
		FROM sessions s JOIN projects p ON p.id = s.project_id
		WHERE s.token_hash = ? AND s.expires_at > ? AND p.disabled = 0`, hashToken(token), unixMilli(time.Now()))
	var sess Session
	var exp, created int64
	p := &sess.Project
	err := row.Scan(&sess.ProjectID, &sess.CSRFToken, &exp,
		&p.ID, &p.Slug, &p.Name, &p.WebUsername, &p.WebPasswordHash, &p.Disabled, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return sess, ErrNotFound
	}
	if err != nil {
		return sess, err
	}
	sess.ExpiresAt = fromMilli(exp)
	p.CreatedAt = fromMilli(created)
	return sess, nil
}

// DeleteSession signs a session out.
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
	return err
}

// DeleteExpiredSessions removes expired webmail and admin sessions.
func (s *Store) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	now := unixMilli(time.Now())
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	res, err = s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at <= ?`, now)
	if err != nil {
		return n, err
	}
	m, _ := res.RowsAffected()
	return n + m, nil
}

// AdminSession is a signed-in web admin session.
type AdminSession struct {
	Username  string
	CSRFToken string
	ExpiresAt time.Time
}

// CreateAdminSession starts an admin session and returns the cookie token.
func (s *Store) CreateAdminSession(ctx context.Context, username string, ttl time.Duration) (string, AdminSession, error) {
	token, err := randomToken()
	if err != nil {
		return "", AdminSession{}, err
	}
	csrf, err := randomToken()
	if err != nil {
		return "", AdminSession{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO admin_sessions (token_hash, username, csrf_token, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?)`, hashToken(token), username, csrf, unixMilli(now), unixMilli(exp)); err != nil {
		return "", AdminSession{}, err
	}
	return token, AdminSession{Username: username, CSRFToken: csrf, ExpiresAt: exp}, nil
}

// GetAdminSession returns a live admin session.
func (s *Store) GetAdminSession(ctx context.Context, token string) (AdminSession, error) {
	var a AdminSession
	if token == "" {
		return a, ErrNotFound
	}
	var exp int64
	err := s.db.QueryRowContext(ctx, `SELECT username, csrf_token, expires_at FROM admin_sessions
		WHERE token_hash = ? AND expires_at > ?`, hashToken(token), unixMilli(time.Now())).Scan(&a.Username, &a.CSRFToken, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	a.ExpiresAt = fromMilli(exp)
	return a, nil
}

// DeleteAdminSession signs an admin session out.
func (s *Store) DeleteAdminSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, hashToken(token))
	return err
}
