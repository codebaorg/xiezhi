//go:build !windows

package synccmd

import (
	"os"
	"syscall"
)

func isHardlinked(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}
