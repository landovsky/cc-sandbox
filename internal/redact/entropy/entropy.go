// Package entropy holds the Shannon-entropy measure shared by the indexer (which values
// are worth indexing) and the rule engine (Gitleaks' per-rule entropy threshold).
package entropy

import "math"

// Shannon returns the entropy of s in bits per byte.
func Shannon(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// High reports whether s looks like a random token: at least 16 bytes and at least
// 3.5 bits per byte (PROPOSAL §4, "what gets indexed").
func High(s string) bool { return len(s) >= 16 && Shannon(s) >= 3.5 }
