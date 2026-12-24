package initcmd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"xiezhi/internal/safeio"
)

const defaultConfigYAML = `# xzhi 最小安全默认配置（schema_version: 1；已存在时 xzhi init 保留不覆盖）
schema_version: 1
glob_engine: doublestar
rules:
  gitleaks: block
  fastcheck: warn
  commit_msg: warn
  pmd: warn
  spotless: warn
  archunit: warn
  enforcer: warn
agent_hooks:
  allow_continue: false
  stop_max_retries: 0
`

type hookPaths struct {
	xzhi           string
	config         string
	gitleaks       string
	gitleaksSHA    string
	gitleaksConfig string
	gitleaksIgnore string
}

type filePlan struct {
	rel         string
	action      Action
	reason      string
	newContent  []byte
	preview     string
	write       bool
	delete      bool
	hadExisting bool
	existing    []byte
	mode        os.FileMode

	applied     bool
	backupPath  string
	bytesBefore int
	bytesAfter  int
}

func (pl filePlan) toResult() FileResult {
	fr := FileResult{
		Path:        pl.rel,
		Action:      pl.action,
		Reason:      pl.reason,
		Preview:     pl.preview,
		Applied:     pl.applied,
		BackupPath:  pl.backupPath,
		BytesBefore: pl.bytesBefore,
		BytesAfter:  pl.bytesAfter,
	}
	return fr
}

type planner struct {
	root           *os.Root
	repoRoot       string
	opts           Options
	mode           Mode
	paths          hookPaths
	extraConflicts []string
}

// planAll preflights every target before any write happens (conflict refuse).
func (p *planner) planAll() ([]filePlan, string) {
	var plans []filePlan

	plan, ioErr := p.planConfigYAML()
	if ioErr != nil {
		return nil, ioErr.Error()
	}
	plans = append(plans, plan)

	plan, ioErr = p.planLefthook()
	if ioErr != nil {
		return nil, ioErr.Error()
	}
	plans = append(plans, plan)

	if p.opts.Client != "codex" {
		plan, ioErr = p.planJSONHooks(claudeHooksSpec(p.paths))
		if ioErr != nil {
			return nil, ioErr.Error()
		}
		plans = append(plans, plan)
	}
	if p.opts.Client != "claude" {
		plan, ioErr = p.planJSONHooks(codexHooksSpec(p.paths))
		if ioErr != nil {
			return nil, ioErr.Error()
		}
		plans = append(plans, plan)
	}

	// Dry-run/apply/check share the same backup-directory preflight so that
	// dry-run cannot report a misleading "ok" when .xiezhi or .xiezhi/backups is
	// a symlink (or non-directory) that would reject/rollback apply.
	if p.mode == ModeDryRun || p.mode == ModeApply || p.mode == ModeCheck {
		conflicts, ioErr := p.preflightBackupDir()
		if ioErr != nil {
			return nil, "backup_preflight_failed"
		}
		p.extraConflicts = append(p.extraConflicts, conflicts...)
	}
	return plans, ""
}

func (p *planner) preflightBackupDir() ([]string, error) {
	var conflicts []string
	fi, err := p.root.Lstat(".xiezhi")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return []string{".xiezhi: symlink_parent_rejected"}, nil
	}
	if !fi.IsDir() {
		return []string{".xiezhi: parent_not_directory"}, nil
	}
	bfi, err := p.root.Lstat(".xiezhi/backups")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if bfi.Mode()&os.ModeSymlink != 0 {
		conflicts = append(conflicts, ".xiezhi/backups: symlink_target_rejected")
	} else if !bfi.IsDir() {
		conflicts = append(conflicts, ".xiezhi/backups: backup_dir_not_directory")
	}
	return conflicts, nil
}

type targetInspect struct {
	exists   bool
	info     os.FileInfo
	content  []byte
	conflict string
}

// inspectTarget verifies every path component is a non-symlink directory and
// the target itself is a regular file (when present), using os.Root so paths
// can never escape the repository root.
func (p *planner) inspectTarget(rel string, maxBytes int64) (targetInspect, error) {
	var out targetInspect
	if !validRelTarget(rel) {
		out.conflict = "target_path_invalid"
		return out, nil
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for i := 0; i < len(parts)-1; i++ {
		if cur == "" {
			cur = parts[i]
		} else {
			cur += "/" + parts[i]
		}
		fi, err := p.root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return out, nil
			}
			return out, err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			out.conflict = "symlink_parent_rejected"
			return out, nil
		}
		if !fi.IsDir() {
			out.conflict = "parent_not_directory"
			return out, nil
		}
	}

	fi, err := p.root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		out.conflict = "symlink_target_rejected"
		return out, nil
	}
	if !fi.Mode().IsRegular() {
		out.conflict = "target_not_regular"
		return out, nil
	}
	out.exists = true
	out.info = fi
	if maxBytes > 0 && fi.Size() > maxBytes {
		out.conflict = "target_too_large"
		return out, nil
	}

	f, err := safeio.RootOpenNoFollowRead(p.root, rel)
	if err != nil {
		if safeio.IsSymlinkError(err) {
			out.conflict = "symlink_target_rejected"
			return out, nil
		}
		return out, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return out, err
	}
	if !ffi.Mode().IsRegular() {
		out.conflict = "target_not_regular"
		return out, nil
	}
	if maxBytes > 0 && ffi.Size() > maxBytes {
		out.conflict = "target_too_large"
		return out, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return out, err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		out.conflict = "target_too_large"
		return out, nil
	}
	out.content = data
	return out, nil
}

func validRelTarget(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\x00\\") {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func (p *planner) planConfigYAML() (filePlan, error) {
	rel := ConfigYAMLRel
	plan := filePlan{rel: rel, mode: DefaultConfigPerm}
	ins, err := p.inspectTarget(rel, MaxConfigReadBytes)
	if err != nil {
		return plan, fmt.Errorf("read_config_yaml_failed")
	}
	if ins.conflict != "" {
		plan.action = ActionConflict
		plan.reason = ins.conflict
		return plan, nil
	}
	if ins.exists {
		plan.hadExisting = true
		plan.existing = ins.content
		plan.mode = ins.info.Mode().Perm()
		if p.mode == ModeUninstall && string(ins.content) == defaultConfigYAML {
			plan.action = ActionRemove
			plan.reason = "generated_config_yaml_removed"
			plan.delete = true
			return plan, nil
		}
		plan.action = ActionPreserve
		plan.reason = "config_yaml_existing_preserved"
		return plan, nil
	}
	if p.mode == ModeUninstall {
		plan.action = ActionAbsent
		plan.reason = "config_yaml_absent"
		return plan, nil
	}
	plan.action = ActionCreate
	plan.reason = "generated_safe_default_config"
	plan.write = true
	plan.newContent = []byte(defaultConfigYAML)
	plan.preview = defaultConfigYAML
	return plan, nil
}

// execute applies planned writes/deletes in order, creating backups for
// modified pre-existing files when backupExisting is true. On failure it makes
// a best-effort rollback of already-applied plans.
func (p *planner) execute(plans []filePlan, backupExisting bool, mutate safeio.FileMutation) error {
	type undo struct {
		idx      int
		wasWrite bool
		created  bool
		removed  bool
	}
	var undos []undo
	externalRollback := mutate != nil
	if mutate == nil {
		mutate = func(_ string, _, _ []byte, _, _ os.FileMode, apply func(func() error) error) error { return apply(nil) }
	}
	rollback := func() {
		if externalRollback {
			return
		}
		for i := len(undos) - 1; i >= 0; i-- {
			u := undos[i]
			pl := plans[u.idx]
			switch {
			case u.created:
				_ = p.root.Remove(pl.rel)
			case u.wasWrite && pl.hadExisting:
				_ = atomicWrite(p.root, pl.rel, pl.existing, pl.mode)
			case u.removed:
				_ = atomicWrite(p.root, pl.rel, pl.existing, pl.mode)
			}
		}
	}

	for i := range plans {
		pl := &plans[i]
		if !pl.write && !pl.delete {
			continue
		}
		if pl.write {
			if backupExisting && pl.hadExisting {
				bp, err := p.writeBackup(pl.rel, pl.existing, pl.mode)
				if err != nil {
					rollback()
					return fmt.Errorf("backup_failed")
				}
				pl.backupPath = bp
			}
			apply := func(verify func() error) error {
				return atomicWriteChecked(p.root, pl.rel, pl.newContent, pl.mode, verify)
			}
			if err := mutate(pl.rel, pl.existing, pl.newContent, pl.mode, pl.mode, apply); err != nil {
				rollback()
				return fmt.Errorf("atomic_write_failed")
			}
			pl.applied = true
			pl.bytesBefore = len(pl.existing)
			pl.bytesAfter = len(pl.newContent)
			undos = append(undos, undo{idx: i, wasWrite: true, created: !pl.hadExisting})
			continue
		}
		if pl.delete {
			fi, err := p.root.Lstat(pl.rel)
			if err != nil {
				rollback()
				return fmt.Errorf("delete_stat_failed")
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				rollback()
				return fmt.Errorf("delete_target_not_regular")
			}
			apply := func(verify func() error) error {
				if verify != nil {
					if err := verify(); err != nil {
						return err
					}
				}
				return p.root.Remove(pl.rel)
			}
			if err := mutate(pl.rel, pl.existing, nil, pl.mode, 0, apply); err != nil {
				rollback()
				return fmt.Errorf("delete_failed")
			}
			pl.applied = true
			pl.bytesBefore = len(pl.existing)
			undos = append(undos, undo{idx: i, removed: true})
		}
	}
	return nil
}

func (p *planner) writeBackup(rel string, content []byte, perm os.FileMode) (string, error) {
	flat := strings.ReplaceAll(rel, "/", "__")
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	base := ".xiezhi/backups/" + ts + "-" + flat + ".bak"
	candidate := base
	for n := 1; n < 1000; n++ {
		if _, err := p.root.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			break
		}
		candidate = fmt.Sprintf("%s.%d", base, n)
	}
	if err := ensureParentDirs(p.root, candidate); err != nil {
		return "", err
	}
	if err := atomicWrite(p.root, candidate, content, perm); err != nil {
		return "", err
	}
	return candidate, nil
}

func ensureParentDirs(root *os.Root, rel string) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, seg := range strings.Split(dir, "/") {
		if seg == "" {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		fi, err := root.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink_parent_rejected")
			}
			if !fi.IsDir() {
				return fmt.Errorf("parent_not_directory")
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if mkErr := root.Mkdir(cur, 0o755); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				fi2, lErr := root.Lstat(cur)
				if lErr != nil || fi2.Mode()&os.ModeSymlink != 0 || !fi2.IsDir() {
					return fmt.Errorf("parent_not_directory")
				}
				continue
			}
			return mkErr
		}
	}
	return nil
}

func atomicWrite(root *os.Root, rel string, data []byte, perm os.FileMode) error {
	return atomicWriteChecked(root, rel, data, perm, nil)
}

func atomicWriteChecked(root *os.Root, rel string, data []byte, perm os.FileMode, verify func() error) error {
	if !validRelTarget(rel) {
		return fmt.Errorf("target_path_invalid")
	}
	if err := ensureParentDirs(root, rel); err != nil {
		return err
	}
	dir := path.Dir(rel)
	base := path.Base(rel)
	var tmpRel string
	var f *os.File
	for attempt := 0; attempt < 32; attempt++ {
		suffix, err := randomHex(8)
		if err != nil {
			return err
		}
		name := "." + base + ".xzhi-tmp-" + suffix
		if dir == "." {
			tmpRel = name
		} else {
			tmpRel = dir + "/" + name
		}
		var openErr error
		f, openErr = safeio.RootOpenExclusiveCreate(root, tmpRel, perm)
		if openErr == nil {
			break
		}
		if errors.Is(openErr, os.ErrExist) {
			continue
		}
		return openErr
	}
	if f == nil {
		return fmt.Errorf("temp_file_create_failed")
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	// Re-check the destination right before rename: never overwrite a symlink or non-regular target.
	if fi, err := root.Lstat(rel); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			_ = root.Remove(tmpRel)
			return fmt.Errorf("target_not_regular")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = root.Remove(tmpRel)
		return err
	}
	if verify != nil {
		if err := verify(); err != nil {
			_ = root.Remove(tmpRel)
			return err
		}
	}
	if err := root.Rename(tmpRel, rel); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}

// WriteControlledFile reuses init's confined, no-symlink atomic writer for setup.
func WriteControlledFile(root *os.Root, rel string, data []byte, perm os.FileMode, verify func() error) error {
	return atomicWriteChecked(root, rel, data, perm, verify)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
