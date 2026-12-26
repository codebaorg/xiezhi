//go:build windows

package synccmd

import "os"

func isHardlinked(_ os.FileInfo) bool {
	return false
}
