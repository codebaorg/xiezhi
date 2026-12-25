package safeio

import "os"

// FileMutation coordinates planner writes with the caller's rollback.
// Nil before or after bytes denote a missing file. Apply calls verify immediately
// before replacing or removing the destination.
type FileMutation func(path string, before, after []byte, beforeMode, afterMode os.FileMode, apply func(verify func() error) error) error
