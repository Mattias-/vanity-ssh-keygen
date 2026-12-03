package matcher

import (
	"slices"
	"testing"

	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher/ignorecase"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher/ignorecaseed25519"
)

type testKey []byte

func (k testKey) SSHPubkey() []byte {
	return k
}

func (k testKey) SSHPrivkey() []byte {
	panic("not implemented") // TODO: Implement
}

func (k testKey) Generate() {
	panic("not implemented") // TODO: Implement
}

type mockMatcher struct {
	pattern string
}

func (m *mockMatcher) SetMatchString(s string)    { m.pattern = s }
func (m *mockMatcher) Match(k keygen.SSHKey) bool { return string(k.SSHPubkey()) == m.pattern }

func TestRegistry(t *testing.T) {
	matchersMu.Lock()
	orig := slices.Clone(matchers)
	matchersMu.Unlock()
	t.Cleanup(func() {
		matchersMu.Lock()
		matchers = orig
		matchersMu.Unlock()
	})

	name := "mock"
	RegisterMatcher(name, func() Matcher { return &mockMatcher{} })

	names := Names()
	if !slices.Contains(names, name) {
		t.Fatalf("Expected %s in names, but not found", name)
	}

	m1, ok := Get(name)
	if !ok {
		t.Fatalf("Expected to find matcher %s, but not found", name)
	}
	if m1 == nil {
		t.Fatal("Matcher is nil")
	}

	m2, ok := Get(name)
	if !ok || m2 == nil {
		t.Fatalf("Expected second Get(%q) to return a non-nil matcher", name)
	}
	m1.SetMatchString("alpha")
	m2.SetMatchString("beta")
	if !m1.Match(testKey("alpha")) || m1.Match(testKey("beta")) {
		t.Fatal("m1 state was unexpectedly affected by m2")
	}
	if !m2.Match(testKey("beta")) || m2.Match(testKey("alpha")) {
		t.Fatal("m2 state was unexpectedly affected by m1")
	}

	RegisterMatcher("nil-factory", nil)
	if slices.Contains(Names(), "nil-factory") {
		t.Fatal("Expected nil factory not to be registered")
	}
	if _, ok := Get("nil-factory"); ok {
		t.Fatal("Expected Get for nil factory to return false")
	}

	_, ok = Get("non-existent")
	if ok {
		t.Fatal("Expected not to find non-existent matcher")
	}
}

func TestValidateMatchString(t *testing.T) {
	valid := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"lowercase", "abcdefghijklmnopqrstuvwxyz"},
		{"uppercase", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"digits", "0123456789"},
		{"symbols", "+/="},
		{"mixed", "VaNiTy09+/="},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := ValidateMatchString(tc.input); err != nil {
				t.Errorf("ValidateMatchString(%q) = %v, want nil", tc.input, err)
			}
		})
	}

	invalid := []struct {
		name  string
		input string
	}{
		{"space", "abc def"},
		{"exclamation", "abc!"},
		{"hyphen", "ssh-ed25519"},
		{"underscore", "abc_def"},
		{"newline", "abc\n"},
		{"unicode kelvin sign", "abc\u212adef"},
		{"unicode accented", "café"},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := ValidateMatchString(tc.input); err == nil {
				t.Errorf("ValidateMatchString(%q) = nil, want error", tc.input)
			}
		})
	}
}

var base64Alphabet = []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/")

func buildBenchmarkED25519Keys(count int) []keygen.SSHKey {
	const prefix = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"
	state := uint64(0x9e3779b97f4a7c15)
	keys := make([]keygen.SSHKey, count)
	for i := range keys {
		buf := make([]byte, 81)
		copy(buf, prefix)
		for j := len(prefix); j < 80; j++ {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			buf[j] = base64Alphabet[state&63]
		}
		buf[80] = '\n'
		k := testKey(buf)
		keys[i] = k
	}
	return keys
}

func BenchmarkMatchIgnorecase(b *testing.B) {
	const poolSize = 256
	keys := buildBenchmarkED25519Keys(poolSize)
	m := ignorecase.New()
	m.SetMatchString("abcdef")
	b.ReportAllocs()

	i := 0
	for b.Loop() {
		_ = m.Match(keys[i&(poolSize-1)])
		i++
	}
}

func BenchmarkMatchIgnorecaseED25519(b *testing.B) {
	const poolSize = 256
	keys := buildBenchmarkED25519Keys(poolSize)
	m := ignorecaseed25519.New()
	m.SetMatchString("abcdef")
	b.ReportAllocs()

	i := 0
	for b.Loop() {
		_ = m.Match(keys[i&(poolSize-1)])
		i++
	}
}
