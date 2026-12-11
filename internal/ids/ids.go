// Package ids generates time-ordered random identifiers.
package ids

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"time"
)

var pattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// New returns a 32-character hex ID: 48 bits of milliseconds followed by 80 random bits,
// so IDs sort by creation time.
func New() string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().UnixMilli())<<16)
	if _, err := rand.Read(b[6:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Valid reports whether s looks like an ID produced by New.
func Valid(s string) bool { return pattern.MatchString(s) }
