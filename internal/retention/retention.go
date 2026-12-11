// Package retention deletes old messages and expired sessions on a schedule.
package retention

import (
	"context"
	"log/slog"
	"time"

	"github.com/mydvh/MailinB/internal/store"
)

// Worker runs the cleanup periodically.
type Worker struct {
	store    *store.Store
	days     int
	interval time.Duration
	log      *slog.Logger
}

// New creates a worker. days <= 0 keeps messages forever (sessions are still cleaned).
func New(st *store.Store, days int, interval time.Duration, log *slog.Logger) *Worker {
	return &Worker{store: st, days: days, interval: interval, log: log}
}

// Run cleans up once immediately and then every interval until ctx is done.
func (w *Worker) Run(ctx context.Context) {
	w.log.Info("retention worker started", "retention_days", w.days, "interval", w.interval.String())
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		if _, err := w.RunOnce(ctx); err != nil && ctx.Err() == nil {
			w.log.Error("retention run failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunOnce performs one cleanup and returns the number of deleted messages.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	deleted := 0
	if w.days > 0 {
		cutoff := time.Now().Add(-time.Duration(w.days) * 24 * time.Hour)
		n, err := w.store.DeleteMessagesBefore(ctx, cutoff)
		deleted = n
		if err != nil {
			return deleted, err
		}
		if n > 0 {
			w.log.Info("retention deleted messages", "count", n, "cutoff", cutoff.UTC().Format(time.RFC3339))
		}
	}
	if _, err := w.store.DeleteExpiredSessions(ctx); err != nil {
		return deleted, err
	}
	return deleted, nil
}
