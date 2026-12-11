package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mydvh/MailinB/internal/auth"
	"github.com/mydvh/MailinB/internal/config"
	"github.com/mydvh/MailinB/internal/retention"
	"github.com/mydvh/MailinB/internal/store"
)

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)

const minPasswordLen = 12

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
		pass, generated, err := choosePassword(*webPass)
		if err != nil {
			return err
		}
		hash, err := auth.HashPassword(pass)
		if err != nil {
			return err
		}
		if err := st.SetProjectWebPassword(ctx, p.ID, hash); err != nil {
			return err
		}
		fmt.Printf("Web password of project %q reset. All members were signed out.\n", p.Slug)
		printSecret("Web username", p.WebUsername)
		if generated {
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
	slug = strings.ToLower(strings.TrimSpace(slug))
	if !slugRe.MatchString(slug) {
		return errors.New("--slug must be 2-40 characters: lowercase letters, digits and dashes")
	}
	if name == "" {
		name = slug
	}
	if webUser == "" {
		webUser = slug
	}
	pass, generated, err := choosePassword(webPass)
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return err
	}
	p, err := st.CreateProject(ctx, slug, name, webUser, hash)
	if errors.Is(err, store.ErrConflict) {
		return errors.New("a project with this slug or web username already exists")
	}
	if err != nil {
		return err
	}
	fmt.Printf("Project %q created.\n\n", p.Slug)
	printSecret("Web username", p.WebUsername)
	if generated {
		printSecret("Web password", pass)
		fmt.Println("\nThe password is shown only once. Share it with project members through a password manager.")
	}
	fmt.Printf("\nNext: create an SMTP credential for the project's applications:\n  mailinb smtp-cred create --project %s --label staging\n", p.Slug)
	return nil
}

func listProjects(ctx context.Context, st *store.Store) error {
	projects, err := st.ListProjects(ctx)
	if err != nil {
		return err
	}
	if len(projects) == 0 {
		fmt.Println("No projects. Create one with: mailinb project create --slug <slug>")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SLUG\tNAME\tWEB USER\tSMTP CREDS\tMESSAGES\tSTATUS\tCREATED")
	for _, p := range projects {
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
	pass := auth.GeneratePassword(24)
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return err
	}
	var cred store.SMTPCredential
	for i := 0; i < 5; i++ {
		cred, err = st.CreateSMTPCredential(ctx, p.ID, p.Slug+"-"+auth.GenerateSuffix(6), hash, *label)
		if !errors.Is(err, store.ErrConflict) {
			break
		}
	}
	if err != nil {
		return err
	}
	_, smtpPort, _ := net.SplitHostPort(cfg.SMTPAddr)
	fmt.Printf("SMTP credential created for project %q.\n\n", p.Slug)
	printSecret("Host", cfg.SMTPHostname)
	printSecret("Port", smtpPort+" (container port; use the published host port)")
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

func choosePassword(given string) (pass string, generated bool, err error) {
	if given == "" {
		return auth.GeneratePassword(20), true, nil
	}
	if len(given) < minPasswordLen {
		return "", false, fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	return given, false, nil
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
