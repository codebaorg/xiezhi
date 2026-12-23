package gitstate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"xiezhi/internal/safeio"
)

const (
	MaxCommitMsgBytes    = 64 << 10 // 64 KiB
	MaxCommitSubjectRune = 72
	MaxMergeSubjectRune  = 200
)

// Accept non-')' scope chars including Unicode (e.g. feat(交易): ...).
var conventionalRe = regexp.MustCompile(`^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([^)\r\n]+\))?!?: .+`)

// ValidateCommitMsgFile opens the message file strictly through an allowed root handle
// (repoRoot or linked worktree's real gitDir) using O_NONBLOCK to prevent FIFO blocking and TOCTOU.
// Error messages never echo commit message body content.
func ValidateCommitMsgFile(callerCWD, repoRoot, gitDir, msgArg string) error {
	if msgArg == "" {
		return errors.New("commit_msg_file_required")
	}
	absMsg := msgArg
	if !filepath.IsAbs(absMsg) {
		absMsg = filepath.Join(callerCWD, msgArg)
	}
	absMsg, err := filepath.Abs(absMsg)
	if err != nil {
		return errors.New("commit_msg_path_invalid")
	}

	var opened *os.File
	for _, base := range []string{repoRoot, gitDir} {
		if base == "" {
			continue
		}
		realBase, bErr := filepath.EvalSymlinks(base)
		if bErr != nil {
			continue
		}
		rel, rErr := filepath.Rel(realBase, absMsg)
		if rErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			// Also try if parent dirs contain symlinks within the same allowed base.
			realParent, pErr := filepath.EvalSymlinks(filepath.Dir(absMsg))
			if pErr != nil {
				continue
			}
			rel, rErr = filepath.Rel(realBase, filepath.Join(realParent, filepath.Base(absMsg)))
			if rErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
				continue
			}
		}
		root, oErr := os.OpenRoot(realBase)
		if oErr != nil {
			continue
		}
		f, fErr := safeio.RootOpenReadNonBlock(root, rel)
		_ = root.Close()
		if fErr != nil {
			continue
		}
		opened = f
		break
	}
	if opened == nil {
		return errors.New("commit_msg_path_outside_allowed_roots_or_unreadable")
	}
	defer opened.Close()

	rfi, err := opened.Stat()
	if err != nil || !rfi.Mode().IsRegular() {
		return errors.New("commit_msg_not_regular_file")
	}
	if rfi.Size() > MaxCommitMsgBytes {
		return fmt.Errorf("commit_msg_exceeds_limit")
	}
	data, err := io.ReadAll(io.LimitReader(opened, MaxCommitMsgBytes+1))
	if err != nil {
		return errors.New("commit_msg_read_failed")
	}
	if len(data) > MaxCommitMsgBytes {
		return errors.New("commit_msg_exceeds_limit")
	}
	return ValidateCommitMsgContent(data)
}

// ValidateCommitMsgContent validates commit message text without echoing sensitive message body.
func ValidateCommitMsgContent(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("commit_msg_invalid_utf8")
	}
	lines := strings.Split(string(data), "\n")
	subject := ""
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) == "" {
			if subject == "" {
				continue
			}
			break
		}
		subject = line
		break
	}
	if subject == "" {
		return errors.New("commit_msg_empty_subject")
	}
	runes := utf8.RuneCountInString(subject)
	if strings.HasPrefix(subject, "Merge ") || strings.HasPrefix(subject, "Revert ") {
		if runes > MaxMergeSubjectRune {
			return errors.New("commit_msg_subject_too_long")
		}
		return nil
	}
	if runes > MaxCommitSubjectRune {
		return errors.New("commit_msg_subject_too_long")
	}
	if !conventionalRe.MatchString(subject) {
		return errors.New("commit_msg_invalid_format")
	}
	return nil
}
