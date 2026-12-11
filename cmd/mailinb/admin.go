package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/config"
	"github.com/mydvh/MailinB/internal/projects"
	"github.com/mydvh/MailinB/internal/retention"
	"github.com/mydvh/MailinB/internal/store"
)

const projectUsage = `Usage: mailinb project <command> [flags]

Commands:
  create --slug SLUG [--name NAME] [--web-user USER] [--web-password PASS]
  list
  reset-web-password --slug SLUG [--web-password PASS]
  disable --slug SLUG
  enable --slug SLUG
  delete --slug SLUG [--yes]
`

const smtpCredUsage = `Usage: mailinb smtp-cred <command> [flags]

Commands:
  create --project SLUG [--label LABEL]
  list --project SLUG
  revoke --username USERNAME
`

// openStore loads the config and opens the store for an admin command.
func openStore() (config.Config, *store.Store, error) {
	cfg, err := config.Load()
	if err != nil {
		return cfg, nil, fmt.Errorf("invalid configuration:\n%w", err)
	}
	st, err := store.Open(context.Background(), cfg.DataDir)
	return cfg, st, err
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func runProject(args []string) error {
	if len(args) == 0 {
		fmt.Print(projectUsage)
		return errors.New("missing command")
	}
	cmd, args := args[0], args[1:]
	fs := newFlags("project " + cmd)
	slug := fs.String("slug", "", "project slug (lowercase letters, digits, dashes)")
	name := fs.String("name", "", "display name (create)")
	webUser := fs.String("web-user", "", "webmail username (create; default: slug)")
	webPass := fs.String("web-password", "", "webmail password (default: generated)")
	yes := fs.Bool("yes", false, "do not ask for confirmation (delete)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	if cmd == "list" {
		_, st, err := openStore()
		if err != nil {
			return err
		}
		defer st.Close()
		return listProjects(ctx, st)
	}
	if cmd != "create" && cmd != "reset-web-password" && cmd != "disable" && cmd != "enable" && cmd != "delete" {
		fmt.Print(projectUsage)
		return fmt.Errorf("unknown project command %q", cmd)
	}
	if *slug == "" {
		return errors.New("--slug is required")
	}

	_, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()

	if cmd == "create" {
		return createProject(ctx, st, *slug, *name, *webUser, *webPass)
	}

	p, err := st.ProjectBySlug(ctx, *slug)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("project %q not found", *slug)
	}
	if err != nil {
		return err
	}

	switch cmd {
	case "reset-web-password":
		pass, err := projects.New(st).ResetWebPassword(ctx, p.ID, *webPass)
		if err != nil {
			return err
		}
		fmt.Printf("Web password of project %q reset. All members were signed out.\n", p.Slug)
		printSecret("Web username", p.WebUsername)
		if pass != "" {
			printSecret("Web password", pass)
			fmt.Println("\nThe password is shown only once. Share it with project members through a password manager.")
		}
	case "disable", "enable":
		if err := st.SetProjectDisabled(ctx, p.ID, cmd == "disable"); err != nil {
			return err
		}
		fmt.Printf("Project %q %sd.\n", p.Slug, cmd)
	case "delete":
		if !*yes && !confirm(fmt.Sprintf("Delete project %q with all its messages? This cannot be undone. Type the slug to confirm: ", p.Slug), p.Slug) {
			return errors.New("aborted")
		}
		if err := st.DeleteProject(ctx, p.ID); err != nil {
			return err
		}
		fmt.Printf("Project %q deleted.\n", p.Slug)
	}
	return nil
}

func createProject(ctx context.Context, st *store.Store, slug, name, webUser, webPass string) error {
	created, err := projects.New(st).CreateProject(ctx, slug, name, webUser, webPass)
	if err != nil {
		return err
	}
	p := created.Project
	fmt.Printf("Project %q created.\n\n", p.Slug)
	printSecret("Web username", p.WebUsername)
	if created.WebPassword != "" {
		printSecret("Web password", created.WebPassword)
		fmt.Println("\nThe password is shown only once. Share it with project members through a password manager.")
	}
	fmt.Printf("\nNext: create an SMTP credential for the project's applications:\n  mailinb smtp-cred create --project %s --label staging\n", p.Slug)
	return nil
}

func listProjects(ctx context.Context, st *store.Store) error {
	list, err := st.ListProjects(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("No projects. Create one with: mailinb project create --slug <slug>")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SLUG\tNAME\tWEB USER\tSMTP CREDS\tMESSAGES\tSTATUS\tCREATED")
	for _, p := range list {
		status := "active"
		if p.Disabled {
			status = "disabled"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n", p.Slug, p.Name, p.WebUsername, p.SMTPCreds,
			p.MessageCount, status, p.CreatedAt.Format("2006-01-02"))
	}
	return tw.Flush()
}

func runSMTPCred(args []string) error {
	if len(args) == 0 {
		fmt.Print(smtpCredUsage)
		return errors.New("missing command")
	}
	cmd, args := args[0], args[1:]
	fs := newFlags("smtp-cred " + cmd)
	project := fs.String("project", "", "project slug")
	label := fs.String("label", "", "free text, e.g. the environment using it (create)")
	username := fs.String("username", "", "SMTP username (revoke)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	switch cmd {
	case "create", "list":
		if *project == "" {
			return errors.New("--project is required")
		}
	case "revoke":
		if *username == "" {
			return errors.New("--username is required")
		}
	default:
		fmt.Print(smtpCredUsage)
		return fmt.Errorf("unknown smtp-cred command %q", cmd)
	}

	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()

	if cmd == "revoke" {
		if err := st.RevokeSMTPCredential(ctx, *username); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("SMTP credential %q not found", *username)
		} else if err != nil {
			return err
		}
		fmt.Printf("SMTP credential %q revoked.\n", *username)
		return nil
	}

	p, err := st.ProjectBySlug(ctx, *project)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("project %q not found", *project)
	}
	if err != nil {
		return err
	}

	if cmd == "list" {
		creds, err := st.ListSMTPCredentials(ctx, p.ID)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USERNAME\tLABEL\tSTATUS\tCREATED\tLAST USED")
		for _, c := range creds {
			status, last := "active", "never"
			if c.Revoked {
				status = "revoked"
			}
			if c.LastUsedAt != nil {
				last = c.LastUsedAt.Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Username, c.Label, status, c.CreatedAt.Format("2006-01-02"), last)
		}
		return tw.Flush()
	}

	// create
	cred, pass, err := projects.New(st).CreateSMTPCredential(ctx, p, *label)
	if err != nil {
		return err
	}
	fmt.Printf("SMTP credential created for project %q.\n\n", p.Slug)
	printSecret("Host", cfg.SMTPHostname)
	printSecret("Port", cfg.SMTPPublicPort)
	printSecret("Username", cred.Username)
	printSecret("Password", pass)
	printSecret("Auth", "PLAIN or LOGIN")
	printSecret("Encryption", map[bool]string{true: "STARTTLS available", false: "none"}[cfg.SMTPTLSCert != ""])
	fmt.Println("\nThe password is shown only once.")
	return nil
}

func runRetention(args []string) error {
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: mailinb retention run")
	}
	cfg, st, err := openStore()
	if err != nil {
		return err
	}
	defer st.Close()
	if cfg.RetentionDays <= 0 {
		fmt.Println("MAILINB_RETENTION_DAYS is 0: messages are kept forever. Only expired sessions are cleaned.")
	}
	n, err := retention.New(st, cfg.RetentionDays, cfg.RetentionInterval, cfg.NewLogger()).RunOnce(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("Deleted %d message(s).\n", n)
	return nil
}

const adminUsage = `Usage: mailinb admin <command>

Commands:
  hash-password   Read a password from stdin and print MAILINB_ADMIN_PASSWORD_HASH for .env
`

func runAdmin(args []string) error {
	if len(args) == 0 || args[0] != "hash-password" {
		fmt.Print(adminUsage)
		return errors.New("unknown or missing admin command")
	}
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprint(os.Stderr, "Admin password (input is visible; prefer piping it in): ")
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	pass := strings.TrimRight(line, "\r\n")
	if len(pass) < 12 {
		return errors.New("the admin password must be at least 12 characters")
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return err
	}
	// Single quotes stop docker compose from expanding the $ signs in the hash.
	fmt.Printf("MAILINB_ADMIN_PASSWORD_HASH='%s'\n", hash)
	return nil
}

func printSecret(label, value string) { fmt.Printf("  %-13s %s\n", label+":", value) }

func confirm(prompt, want string) bool {
	fmt.Print(prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	return strings.TrimSpace(line) == want
}
