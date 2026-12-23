// Package safeio provides cross-platform, symlink/reparse-point-aware file
// opening primitives using only the Go standard library.
package safeio

import "errors"

// ErrSymlinkOrReparse is returned when an open or check rejects a symlink
// (Unix) or reparse point such as an NTFS symlink or junction (Windows).
var ErrSymlinkOrReparse = errors.New("symlink_or_reparse_point")

// ErrNotRegularFile is returned when a non-regular file (e.g. pipe or device)
// is rejected by handle-level verification.
var ErrNotRegularFile = errors.New("not_regular_file")
