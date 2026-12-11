package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Project is a tenant: it owns mailboxes, messages and credentials.
type Project struct {
	ID              int64
	Slug            string
	Name            string
	WebUsername     string
	WebPasswordHash string
	Disabled        bool
	CreatedAt       time.Time

	// Filled by ListProjects and ProjectStatsBySlug only.
	MessageCount  int
	TotalBytes    int64
	LastMessageAt *time.Time
	SMTPCreds     int
}

const projectColumns = `p.id, p.slug, p.name, p.web_username, p.web_password_hash, p.disabled, p.created_at`

func scanProject(r rowScanner, extra ...any) (Project, error) {
	var p Project
	var created int64
	dest := append([]any{&p.ID, &p.Slug, &p.Name, &p.WebUsername, &p.WebPasswordHash, &p.Disabled, &created}, extra...)
	if err := r.Scan(dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return p, ErrNotFound
		}
		return p, err
	}
	p.CreatedAt = fromMilli(created)
	return p, nil
}

// CreateProject inserts a project. Slug and web username must be unique.
func (s *Store) CreateProject(ctx context.Context, slug, name, webUsername, webPasswordHash string) (Project, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `INSERT INTO projects (slug, name, web_username, web_password_hash, created_at)
		VALUES (?, ?, ?, ?, ?)`, slug, name, webUsername, webPasswordHash, unixMilli(now))
	if err != nil {
		if isUniqueViolation(err) {
			return Project{}, ErrConflict
		}
		return Project{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Project{}, err
	}
	return Project{ID: id, Slug: slug, Name: name, WebUsername: webUsername,
		WebPasswordHash: webPasswordHash, CreatedAt: now}, nil
}

// ListProjects returns all projects with usage statistics.
func (s *Store) ListProjects(ctx context.Context) ([]Project, error) {
	return s.projectsWithStats(ctx, "", nil)
}

// ProjectStatsBySlug returns one project with usage statistics.
func (s *Store) ProjectStatsBySlug(ctx context.Context, slug string) (Project, error) {
	ps, err := s.projectsWithStats(ctx, "WHERE p.slug = ?", []any{slug})
	if err != nil {
		return Project{}, err
	}
	if len(ps) == 0 {
		return Project{}, ErrNotFound
	}
	return ps[0], nil
}

func (s *Store) projectsWithStats(ctx context.Context, where string, args []any) ([]Project, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+projectColumns+`,
		COALESCE(st.n, 0), COALESCE(st.bytes, 0), st.last,
		(SELECT COUNT(*) FROM smtp_credentials c WHERE c.project_id = p.id AND c.revoked = 0)
		FROM projects p
		LEFT JOIN (SELECT project_id, COUNT(*) AS n, SUM(size) AS bytes, MAX(received_at) AS last
		           FROM messages GROUP BY project_id) st ON st.project_id = p.id
		`+where+` ORDER BY p.slug`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var msgs, creds int
		var bytes int64
		var last sql.NullInt64
		p, err := scanProject(rows, &msgs, &bytes, &last, &creds)
		if err != nil {
			return nil, err
		}
		p.MessageCount, p.TotalBytes, p.SMTPCreds = msgs, bytes, creds
		if last.Valid {
			t := fromMilli(last.Int64)
			p.LastMessageAt = &t
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateProjectName changes a project's display name.
func (s *Store) UpdateProjectName(ctx context.Context, projectID int64, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE projects SET name = ? WHERE id = ?`, name, projectID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ProjectBySlug looks a project up by slug.
func (s *Store) ProjectBySlug(ctx context.Context, slug string) (Project, error) {
	return scanProject(s.db.QueryRowContext(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.slug = ?`, slug))
}

// ProjectByWebUsername looks a project up by its (case-insensitive) web login.
func (s *Store) ProjectByWebUsername(ctx context.Context, username string) (Project, error) {
	return scanProject(s.db.QueryRowContext(ctx, `SELECT `+projectColumns+` FROM projects p WHERE p.web_username = ?`, username))
}

// SetProjectWebPassword replaces the web password and signs every member out.
func (s *Store) SetProjectWebPassword(ctx context.Context, projectID int64, hash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE projects SET web_password_hash = ? WHERE id = ?`, hash, projectID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE project_id = ?`, projectID); err != nil {
		return err
	}
	return tx.Commit()
}

// SetProjectDisabled disables or enables a project. Disabling signs members out;
// disabled projects can neither log in nor receive mail.
func (s *Store) SetProjectDisabled(ctx context.Context, projectID int64, disabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE projects SET disabled = ? WHERE id = ?`, disabled, projectID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE project_id = ?`, projectID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteProject removes a project with all its credentials, sessions, messages and files.
func (s *Store) DeleteProject(ctx context.Context, projectID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM projects WHERE id = ?`, projectID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	// Project IDs are AUTOINCREMENT and never reused, so the directory is safe to drop.
	return os.RemoveAll(filepath.Join(s.blobDir, strconv.FormatInt(projectID, 10)))
}
