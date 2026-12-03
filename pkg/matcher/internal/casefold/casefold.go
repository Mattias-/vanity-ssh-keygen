package casefold

// Pattern holds a precomputed ASCII case-insensitive search pattern.
type Pattern struct {
	lower      []byte
	firstLower byte
	firstUpper byte
}

// Set precomputes the lowercase byte slice and first-byte case variants
// for ASCII case-insensitive substring matching.
func (p *Pattern) Set(s string) {
	if len(s) == 0 {
		p.lower = nil
		p.firstLower = 0
		p.firstUpper = 0
		return
	}

	lower := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower[i] = c
	}

	p.lower = lower
	p.firstLower = lower[0]
	if p.firstLower >= 'a' && p.firstLower <= 'z' {
		p.firstUpper = p.firstLower - ('a' - 'A')
	} else {
		p.firstUpper = p.firstLower
	}
}

// Contains reports whether b contains the pattern using ASCII case-insensitive matching.
func (p *Pattern) Contains(b []byte) bool {
	n := len(p.lower)
	if n == 0 {
		return true
	}
	if n > len(b) {
		return false
	}

	firstLower := p.firstLower
	firstUpper := p.firstUpper
	rest := p.lower[1:]

	for i, c := range b[:len(b)-n+1] {
		if c != firstLower && c != firstUpper {
			continue
		}
		match := true
		for j, target := range rest {
			bc := b[i+1+j]
			if bc >= 'A' && bc <= 'Z' {
				bc += 'a' - 'A'
			}
			if bc != target {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
