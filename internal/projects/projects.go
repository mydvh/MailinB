// Package projects holds the project and credential operations shared by the
// admin CLI and the web admin: validation, password generation and hashing.
package projects

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/store"
)

// MinPasswordLen is the minimum length of a chosen web password.
const MinPasswordLen = 12

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$`)
	// reserved slugs would clash with admin routes.
	reserved = map[string]bool{"new": true, "admin": true}
)

// ValidationError is a user-facing input error.
type ValidationError string

func (e ValidationError) Error() string { return string(e) }

// IsValidation reports whether err is a ValidationError.
func IsValidation(err error) bool {
	var v ValidationError
	return errors.As(err, &v)
}

// Service performs project administration.
type Service struct {
	store *store.Store
}

// New creates the service.
func New(st *store.Store) *Service { return &Service{store: st} }

// Created is the result of CreateProject. WebPassword is set only when it was generated.
type Created struct {
	Project     store.Project
	WebPassword string
}

// NormalizeSlug lowercases and trims a slug.
func NormalizeSlug(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// CreateProject validates the input and creates a project.
// An empty webPassword generates one, returned in Created.WebPassword.
func (s *Service) CreateProject(ctx context.Context, slug, name, webUser, webPassword string) (Created, error) {
	slug = NormalizeSlug(slug)
	name = strings.TrimSpace(name)
	webUser = strings.TrimSpace(webUser)
	if !slugRe.MatchString(slug) || reserved[slug] {
		return Created{}, ValidationError("Slug must be 2-40 characters: lowercase letters, digits and dashes (not \"new\" or \"admin\").")
	}
	if name == "" {
		name = slug
	}
	if len(name) > 100 {
		return Created{}, ValidationError("Name must be at most 100 characters.")
	}
	if webUser == "" {
		webUser = slug
	}
	if !usernameRe.MatchString(webUser) {
		return Created{}, ValidationError("Web username must be 2-64 characters: letters, digits, dot, dash, underscore or @.")
	}
	pass, generated, err := choosePassword(webPassword)
	if err != nil {
		return Created{}, err
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return Created{}, err
	}
	p, err := s.store.CreateProject(ctx, slug, name, webUser, hash)
	if errors.Is(err, store.ErrConflict) {
		return Created{}, ValidationError("A project with this slug or web username already exists.")
	}
	if err != nil {
		return Created{}, err
	}
	c := Created{Project: p}
	if generated {
		c.WebPassword = pass
	}
	return c, nil
}

// RenameProject changes the display name.
func (s *Service) RenameProject(ctx context.Context, projectID int64, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return ValidationError("Name must be 1-100 characters.")
	}
	return s.store.UpdateProjectName(ctx, projectID, name)
}

// ResetWebPassword sets a new web password (generated when empty) and signs members out.
// It returns the password only when it was generated.
func (s *Service) ResetWebPassword(ctx context.Context, projectID int64, webPassword string) (string, error) {
	pass, generated, err := choosePassword(webPassword)
	if err != nil {
		return "", err
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return "", err
	}
	if err := s.store.SetProjectWebPassword(ctx, projectID, hash); err != nil {
		return "", err
	}
	if generated {
		return pass, nil
	}
	return "", nil
}

// CreateSMTPCredential creates a credential named <slug>-<random> and returns its password.
func (s *Service) CreateSMTPCredential(ctx context.Context, p store.Project, label string) (store.SMTPCredential, string, error) {
	label = strings.TrimSpace(label)
	if len(label) > 100 {
		return store.SMTPCredential{}, "", ValidationError("Label must be at most 100 characters.")
	}
	pass := auth.GeneratePassword(24)
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return store.SMTPCredential{}, "", err
	}
	for i := 0; i < 5; i++ {
		cred, err := s.store.CreateSMTPCredential(ctx, p.ID, p.Slug+"-"+auth.GenerateSuffix(6), hash, label)
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		return cred, pass, err
	}
	return store.SMTPCredential{}, "", fmt.Errorf("could not generate a unique SMTP username")
}

func choosePassword(given string) (pass string, generated bool, err error) {
	if given == "" {
		return auth.GeneratePassword(20), true, nil
	}
	if len(given) < MinPasswordLen {
		return "", false, ValidationError(fmt.Sprintf("Password must be at least %d characters.", MinPasswordLen))
	}
	return given, false, nil
}
