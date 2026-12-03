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

type mockMatcher struct{}

func (m *mockMatcher) SetMatchString(s string)    {}
func (m *mockMatcher) Match(k keygen.SSHKey) bool { return false }

func TestRegistry(t *testing.T) {
	name := "mock"
	matcher := &mockMatcher{}

	RegisterMatcher(name, matcher)

	names := Names()
	found := slices.Contains(names, name)
	if !found {
		t.Fatalf("Expected %s in names, but not found", name)
	}

	m, ok := Get(name)
	if !ok {
		t.Fatalf("Expected to find matcher %s, but not found", name)
	}
	if m == nil {
		t.Fatal("Matcher is nil")
	}

	_, ok = Get("non-existent")
	if ok {
		t.Fatal("Expected not to find non-existent matcher")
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
