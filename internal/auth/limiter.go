package auth

import (
	"sync"
	"time"
)

// Limiter blocks a key (e.g. a client IP) for one window after too many failures in that window.
type Limiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	now     func() time.Time
	entries map[string]*limiterEntry
}

type limiterEntry struct {
	failures     int
	first        time.Time
	blockedUntil time.Time
}

// NewLimiter allows up to max failures per window before blocking the key for one window.
func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, now: time.Now, entries: map[string]*limiterEntry{}}
}

// Allowed reports whether the key may try again.
func (l *Limiter) Allowed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return true
	}
	now := l.now()
	if now.Before(e.blockedUntil) {
		return false
	}
	if now.Sub(e.first) > l.window {
		delete(l.entries, key)
	}
	return true
}

// Fail records a failed attempt.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) > 10000 {
		l.prune(now)
	}
	e, ok := l.entries[key]
	if !ok || (now.Sub(e.first) > l.window && !now.Before(e.blockedUntil)) {
		e = &limiterEntry{first: now}
		l.entries[key] = e
	}
	e.failures++
	if e.failures >= l.max {
		e.blockedUntil = now.Add(l.window)
	}
}

// Success clears the key's failures.
func (l *Limiter) Success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (l *Limiter) prune(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.first) > l.window && !now.Before(e.blockedUntil) {
			delete(l.entries, k)
		}
	}
}
