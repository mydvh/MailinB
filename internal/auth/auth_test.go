package auth

import (
	"testing"
	"time"
)

func TestHashAndVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("correct horse battery staple", h) {
		t.Fatal("expected password to verify")
	}
	if VerifyPassword("wrong", h) {
		t.Fatal("wrong password verified")
	}
	for _, bad := range []string{"", "plain", "$argon2id$v=19$m=1,t=1,p=1$xx$yy", "$bcrypt$..."} {
		if VerifyPassword("x", bad) {
			t.Fatalf("malformed hash %q verified", bad)
		}
	}
}

func TestGeneratePassword(t *testing.T) {
	a, b := GeneratePassword(24), GeneratePassword(24)
	if len(a) != 24 || a == b {
		t.Fatalf("unexpected passwords %q %q", a, b)
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(3, time.Minute)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.Allowed("ip") {
			t.Fatalf("blocked after %d failures", i)
		}
		l.Fail("ip")
	}
	if l.Allowed("ip") {
		t.Fatal("expected block after 3 failures")
	}
	if !l.Allowed("other") {
		t.Fatal("other key must not be blocked")
	}
	now = now.Add(61 * time.Second)
	if !l.Allowed("ip") {
		t.Fatal("expected block to expire")
	}
}
