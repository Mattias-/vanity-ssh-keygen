package casefold

import "testing"

func TestPatternContains(t *testing.T) {
	testCases := []struct {
		name    string
		pattern string
		input   string
		want    bool
	}{
		{
			name:    "empty pattern matches empty input",
			pattern: "",
			input:   "",
			want:    true,
		},
		{
			name:    "empty pattern matches non-empty input",
			pattern: "",
			input:   "abcdef",
			want:    true,
		},
		{
			name:    "non-empty pattern does not match empty input",
			pattern: "a",
			input:   "",
			want:    false,
		},
		{
			name:    "oversized pattern",
			pattern: "abcdefg",
			input:   "abcdef",
			want:    false,
		},
		{
			name:    "exact length mixed case",
			pattern: "AbCdEf",
			input:   "aBcDeF",
			want:    true,
		},
		{
			name:    "single char lowercase pattern matches uppercase",
			pattern: "z",
			input:   "xxxZyyy",
			want:    true,
		},
		{
			name:    "single char uppercase pattern matches lowercase",
			pattern: "Z",
			input:   "xxxzyyy",
			want:    true,
		},
		{
			name:    "non-alpha first byte match",
			pattern: "9aB",
			input:   "xxx9Ab",
			want:    true,
		},
		{
			name:    "non-alpha first byte no match",
			pattern: "9aB",
			input:   "xxx8Ab",
			want:    false,
		},
		{
			name:    "partial prefix backtracking repeated char",
			pattern: "aaB",
			input:   "AAAab",
			want:    true,
		},
		{
			name:    "partial prefix backtracking alternating",
			pattern: "AbAbC",
			input:   "aBaBaBc",
			want:    true,
		},
		{
			name:    "partial prefix backtracking fails at end",
			pattern: "AbAbC",
			input:   "aBaBaBd",
			want:    false,
		},
		{
			name:    "match at start",
			pattern: "HeLLo",
			input:   "hello world",
			want:    true,
		},
		{
			name:    "match at end",
			pattern: "WoRLd",
			input:   "hello WORLD",
			want:    true,
		},
		{
			name:    "case sensitivity boundary chars non-letters",
			pattern: "[\\]^_`",
			input:   "[\\]^_`",
			want:    true,
		},
		{
			name:    "non-letter ASCII between Z and a not folded",
			pattern: "[",
			input:   "{",
			want:    false,
		},
		{
			name:    "unicode kelvin sign in pattern does not fold to ASCII k",
			pattern: "\u212a",
			input:   "kK",
			want:    false,
		},
		{
			name:    "ASCII k in pattern does not match unicode kelvin sign",
			pattern: "k",
			input:   "\u212a",
			want:    false,
		},
		{
			name:    "unicode long s does not fold to ASCII s",
			pattern: "\u017f",
			input:   "sS",
			want:    false,
		},
		{
			name:    "non-ASCII uppercase letter does not fold to lowercase",
			pattern: "É",
			input:   "é",
			want:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var p Pattern
			p.Set(tc.pattern)
			got := p.Contains([]byte(tc.input))
			if got != tc.want {
				t.Errorf("Pattern(%q).Contains(%q) = %v, want %v", tc.pattern, tc.input, got, tc.want)
			}
		})
	}
}

func TestPatternResetToEmpty(t *testing.T) {
	var p Pattern
	p.Set("abc")
	if p.Contains([]byte("xyz")) {
		t.Fatal("expected false before reset")
	}
	p.Set("")
	if !p.Contains([]byte("xyz")) {
		t.Fatal("expected true after resetting pattern to empty")
	}
}

func TestPatternContainsZeroAllocs(t *testing.T) {
	var p Pattern
	p.Set("AbCdEf")
	input := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI0123456789abcdefghijklmnopqrstuvwxyzABC")

	allocs := testing.AllocsPerRun(100, func() {
		_ = p.Contains(input)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op, got %v", allocs)
	}
}
