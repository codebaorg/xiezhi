//go:build !windows

package safeio

// ContainsNonACP always returns false on non-Windows platforms where argv is
// not transcoded through a legacy ANSI code page.
func ContainsNonACP(string) bool {
	return false
}
