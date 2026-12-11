package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func mustProject(t *testing.T, st *Store, slug string) Project {
	t.Helper()
	p, err := st.CreateProject(context.Background(), slug, slug, slug, "hash")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustMessage(t *testing.T, st *Store, projectID int64, rcpts ...string) Message {
	t.Helper()
	m, err := st.SaveMessage(context.Background(), NewMessage{
		ProjectID: projectID, Recipients: rcpts, Raw: []byte("Subject: hi\r\n\r\nbody"),
		Subject: "hi", EnvelopeFrom: "app@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestProjectUniqueness(t *testing.T) {
	st := newTestStore(t)
	mustProject(t, st, "alpha")
	if _, err := st.CreateProject(context.Background(), "alpha", "x", "other", "h"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate slug: got %v", err)
	}
	if _, err := st.CreateProject(context.Background(), "beta", "x", "ALPHA", "h"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate web username (case-insensitive): got %v", err)
	}
}

func TestTenantIsolation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	a := mustProject(t, st, "alpha")
	b := mustProject(t, st, "beta")
	ma := mustMessage(t, st, a.ID, "User@A.test", "user@a.test", "other@a.test")
	mustMessage(t, st, b.ID, "user@b.test")

	if _, err := st.GetMessage(ctx, b.ID, ma.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("project B read project A's message: %v", err)
	}
	if err := st.DeleteMessage(ctx, b.ID, ma.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("project B deleted project A's message: %v", err)
	}
	if err := st.SetRead(ctx, b.ID, ma.ID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("project B changed project A's message: %v", err)
	}

	boxes, err := st.ListMailboxes(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(boxes) != 2 || boxes[0].Address != "other@a.test" || boxes[1].Address != "user@a.test" {
		t.Fatalf("unexpected mailboxes for A: %+v", boxes)
	}

	msgs, total, err := st.ListMessages(ctx, MessageQuery{ProjectID: b.ID, Mailbox: "user@a.test"})
	if err != nil || total != 0 || len(msgs) != 0 {
		t.Fatalf("project B sees A's mailbox: %d %v", total, err)
	}

	n, err := st.DeleteMessages(ctx, b.ID, "")
	if err != nil || n != 1 {
		t.Fatalf("delete all of B: n=%d err=%v", n, err)
	}
	if m, _ := st.GetMessage(ctx, a.ID, ma.ID); m.ID != ma.ID {
		t.Fatal("deleting B's messages removed A's message")
	}
	if len(got(t, st, a.ID, ma.ID).Recipients) != 2 {
		t.Fatal("expected two distinct recipients")
	}
}

func got(t *testing.T, st *Store, pid int64, id string) Message {
	t.Helper()
	m, err := st.GetMessage(context.Background(), pid, id)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSearchAndMailboxFilter(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	p := mustProject(t, st, "alpha")
	_, err := st.SaveMessage(ctx, NewMessage{ProjectID: p.ID, Recipients: []string{"x@a.test"},
		Raw: []byte("x"), Subject: "Your OTP is 100%"})
	if err != nil {
		t.Fatal(err)
	}
	mustMessage(t, st, p.ID, "y@a.test")

	_, total, _ := st.ListMessages(ctx, MessageQuery{ProjectID: p.ID, Search: "100%"})
	if total != 1 {
		t.Fatalf("search: want 1, got %d", total)
	}
	_, total, _ = st.ListMessages(ctx, MessageQuery{ProjectID: p.ID, Search: "%"})
	if total != 1 {
		t.Fatalf("LIKE wildcard not escaped: got %d", total)
	}
	_, total, _ = st.ListMessages(ctx, MessageQuery{ProjectID: p.ID, Mailbox: "Y@A.TEST"})
	if total != 1 {
		t.Fatalf("mailbox filter: want 1, got %d", total)
	}
}

func TestDeleteRemovesFilesAndRetention(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	p := mustProject(t, st, "alpha")
	m := mustMessage(t, st, p.ID, "x@a.test")
	if _, err := os.Stat(st.blobFile(m.BlobPath)); err != nil {
		t.Fatalf("blob not written: %v", err)
	}
	n, err := st.DeleteMessagesBefore(ctx, time.Now().Add(-time.Hour))
	if err != nil || n != 0 {
		t.Fatalf("retention deleted a fresh message: n=%d err=%v", n, err)
	}
	n, err = st.DeleteMessagesBefore(ctx, time.Now().Add(time.Second))
	if err != nil || n != 1 {
		t.Fatalf("retention: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(st.blobFile(m.BlobPath)); !os.IsNotExist(err) {
		t.Fatalf("blob not removed: %v", err)
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	p := mustProject(t, st, "alpha")
	token, _, err := st.CreateSession(ctx, p.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s, err := st.GetSession(ctx, token)
	if err != nil || s.Project.Slug != "alpha" || s.CSRFToken == "" {
		t.Fatalf("get session: %+v %v", s, err)
	}
	if err := st.SetProjectDisabled(ctx, p.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetSession(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session survived project disable: %v", err)
	}
}

func TestDeleteProject(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	p := mustProject(t, st, "alpha")
	m := mustMessage(t, st, p.ID, "x@a.test")
	if _, err := st.CreateSMTPCredential(ctx, p.ID, "alpha-abc", "h", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteProject(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.SMTPCredentialByUsername(ctx, "alpha-abc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("credential survived: %v", err)
	}
	if _, err := os.Stat(st.blobFile(m.BlobPath)); !os.IsNotExist(err) {
		t.Fatalf("blob survived: %v", err)
	}
}
