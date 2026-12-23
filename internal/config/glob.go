package config

import (
	"errors"
	"fmt"
	"strings"
)

const (
	MaxGlobLen      = 512
	MaxGlobSegments = 32
	MaxPathSegments = 64
)

var (
	ErrInvalidPattern = errors.New("invalid glob pattern")
	ErrInvalidPath    = errors.New("invalid relative path")
)

// ValidateGlob checks that pattern is a safe, bounded, repo-root-relative POSIX doublestar glob.
func ValidateGlob(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("%w: empty pattern", ErrInvalidPattern)
	}
	if len(pattern) > MaxGlobLen {
		return fmt.Errorf("%w: pattern exceeds %d bytes", ErrInvalidPattern, MaxGlobLen)
	}
	if strings.ContainsRune(pattern, 0) {
		return fmt.Errorf("%w: nul byte not allowed", ErrInvalidPattern)
	}
	if strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("%w: absolute path not allowed", ErrInvalidPattern)
	}
	if strings.Contains(pattern, "\\") {
		return fmt.Errorf("%w: backslash not allowed", ErrInvalidPattern)
	}
	segs := strings.Split(pattern, "/")
	if len(segs) > MaxGlobSegments {
		return fmt.Errorf("%w: segment count exceeds %d", ErrInvalidPattern, MaxGlobSegments)
	}
	for _, seg := range segs {
		if seg == "" {
			return fmt.Errorf("%w: empty path segment", ErrInvalidPattern)
		}
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: dot segment not allowed", ErrInvalidPattern)
		}
		if seg != "**" && strings.Contains(seg, "**") {
			return fmt.Errorf("%w: embedded '**' not allowed", ErrInvalidPattern)
		}
	}
	return nil
}

// MatchGlob matches a repo-root-relative POSIX path against a validated doublestar glob
// using O(m*n) memory-O(n) two-row segmented dynamic programming.
// Returns explicit ErrInvalidPath for malformed candidate paths rather than silently returning false.
func MatchGlob(pattern, relPath string) (bool, error) {
	if err := ValidateGlob(pattern); err != nil {
		return false, err
	}
	if err := ValidateRelPath(relPath); err != nil {
		return false, err
	}

	rawPatSegs := strings.Split(pattern, "/")
	patSegs := make([]string, 0, len(rawPatSegs))
	for _, s := range rawPatSegs {
		if s == "**" && len(patSegs) > 0 && patSegs[len(patSegs)-1] == "**" {
			continue
		}
		patSegs = append(patSegs, s)
	}
	pathSegs := strings.Split(relPath, "/")

	m := len(patSegs)
	n := len(pathSegs)
	prev := make([]bool, n+1)
	curr := make([]bool, n+1)
	prev[0] = true
	for i := 1; i <= m; i++ {
		ps := patSegs[i-1]
		curr[0] = ps == "**" && prev[0]
		for j := 1; j <= n; j++ {
			if ps == "**" {
				// ** matches zero segments (prev[j]) or consumes one segment (curr[j-1]).
				curr[j] = prev[j] || curr[j-1]
			} else {
				curr[j] = prev[j-1] && matchSegment(ps, pathSegs[j-1])
			}
		}
		prev, curr = curr, prev
		for j := range curr {
			curr[j] = false
		}
	}
	return prev[n], nil
}

// ValidateRelPath verifies a bounded repo-root-relative POSIX path without escaping or empty segments.
func ValidateRelPath(relPath string) error {
	if relPath == "" {
		return fmt.Errorf("%w: empty", ErrInvalidPath)
	}
	if strings.HasPrefix(relPath, "/") {
		return fmt.Errorf("%w: absolute", ErrInvalidPath)
	}
	if strings.ContainsRune(relPath, 0) {
		return fmt.Errorf("%w: nul byte", ErrInvalidPath)
	}
	segs := strings.Split(relPath, "/")
	if len(segs) > MaxPathSegments {
		return fmt.Errorf("%w: segment count exceeds %d", ErrInvalidPath, MaxPathSegments)
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid segment", ErrInvalidPath)
		}
	}
	return nil
}

func matchSegment(pat, s string) bool {
	pr := []rune(pat)
	sr := []rune(s)
	m := len(pr)
	n := len(sr)
	prev := make([]bool, n+1)
	curr := make([]bool, n+1)
	prev[0] = true
	for i := 1; i <= m; i++ {
		p := pr[i-1]
		curr[0] = p == '*' && prev[0]
		for j := 1; j <= n; j++ {
			switch p {
			case '*':
				curr[j] = prev[j] || curr[j-1]
			case '?':
				curr[j] = prev[j-1]
			default:
				curr[j] = prev[j-1] && p == sr[j-1]
			}
		}
		prev, curr = curr, prev
		for j := range curr {
			curr[j] = false
		}
	}
	return prev[n]
}
