package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SMTPCredential lets an application submit mail into one project.
type SMTPCredential struct {
	ID           int64
	ProjectID    int64
	Username     string
	PasswordHash string
	Label        string
	Revoked      bool
	CreatedAt    time.Time
	LastUsedAt   *time.Time
}

const credColumns = `c.id, c.project_id, c.username, c.password_hash, c.label, c.revoked, c.created_at, c.last_used_at`

func scanCred(r rowScanner, extra ...any) (SMTPCredential, error) {
	var c SMTPCredential
	var created int64
	var lastUsed sql.NullInt64
	dest := append([]any{&c.ID, &c.ProjectID, &c.Username, &c.PasswordHash, &c.Label, &c.Revoked, &created, &lastUsed}, extra...)
	if err := r.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return c, ErrNotFound
		}
		return c, err
	}
	c.CreatedAt = fromMilli(created)
	if lastUsed.Valid {
		t := fromMilli(lastUsed.Int64)
		c.LastUsedAt = &t
	}
	return c, nil
}

// CreateSMTPCredential adds an SMTP credential to a project.
func (s *Store) CreateSMTPCredential(ctx context.Context, projectID int64, username, passwordHash, label string) (SMTPCredential, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `INSERT INTO smtp_credentials (project_id, username, password_hash, label, created_at)
		VALUES (?, ?, ?, ?, ?)`, projectID, username, passwordHash, label, unixMilli(now))
	if err != nil {
		if isUniqueViolation(err) {
			return SMTPCredential{}, ErrConflict
		}
		return SMTPCredential{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SMTPCredential{}, err
	}
	return SMTPCredential{ID: id, ProjectID: projectID, Username: username, PasswordHash: passwordHash,
		Label: label, CreatedAt: now}, nil
}

// ListSMTPCredentials returns a project's credentials, newest first.
func (s *Store) ListSMTPCredentials(ctx context.Context, projectID int64) ([]SMTPCredential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+credColumns+` FROM smtp_credentials c
		WHERE c.project_id = ? ORDER BY c.created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SMTPCredential
	for rows.Next() {
		c, err := scanCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SMTPCredentialByUsername returns the credential and its project.
func (s *Store) SMTPCredentialByUsername(ctx context.Context, username string) (SMTPCredential, Project, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+credColumns+`, `+projectColumns+`
		FROM smtp_credentials c JOIN projects p ON p.id = c.project_id WHERE c.username = ?`, username)
	var p Project
	var pCreated int64
	c, err := scanCred(row, &p.ID, &p.Slug, &p.Name, &p.WebUsername, &p.WebPasswordHash, &p.Disabled, &pCreated)
	if err != nil {
		return c, p, err
	}
	p.CreatedAt = fromMilli(pCreated)
	return c, p, nil
}

// RevokeSMTPCredential disables a credential permanently.
func (s *Store) RevokeSMTPCredential(ctx context.Context, username string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE smtp_credentials SET revoked = 1 WHERE username = ?`, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeSMTPCredentialByID revokes a credential that belongs to the given project.
func (s *Store) RevokeSMTPCredentialByID(ctx context.Context, projectID, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE smtp_credentials SET revoked = 1 WHERE project_id = ? AND id = ?`, projectID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchSMTPCredential records the last successful use.
func (s *Store) TouchSMTPCredential(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE smtp_credentials SET last_used_at = ? WHERE id = ?`,
		unixMilli(time.Now()), id)
	return err
}
