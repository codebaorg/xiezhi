package setupcmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"

	"xiezhi/internal/initcmd"
	"xiezhi/internal/safeio"
)

type original struct {
	data []byte
	perm os.FileMode
}

func readOriginal(root *os.Root, rel string) ([]byte, os.FileMode, error) {
	if err := safeio.ValidateStrictRelSlashPath(rel); err != nil {
		return nil, 0, err
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for _, seg := range parts[:len(parts)-1] {
		if cur != "" {
			cur += "/"
		}
		cur += seg
		fi, err := root.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, nil
		}
		if err != nil {
			return nil, 0, err
		}
		if !fi.IsDir() || safeio.IsReparsePoint(fi) {
			return nil, 0, errors.New("parent_not_regular")
		}
	}
	fi, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() || safeio.IsReparsePoint(fi) || fi.Size() > 4<<20 {
		return nil, 0, errors.New("target_not_regular")
	}
	f, err := safeio.RootOpenNoFollowRead(root, rel)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || len(data) > 4<<20 {
		return nil, 0, errors.New("target_read_failed")
	}
	if data == nil {
		data = []byte{}
	}
	return data, fi.Mode().Perm(), nil
}

func capture(root *os.Root, paths []string) (map[string]original, error) {
	out := map[string]original{}
	for _, p := range paths {
		b, perm, err := readOriginal(root, p)
		if err != nil {
			return nil, err
		}
		out[p] = original{b, perm}
	}
	return out, nil
}

func (f original) equal(other original) bool {
	return (f.data == nil) == (other.data == nil) && bytes.Equal(f.data, other.data) &&
		(f.data == nil || runtime.GOOS == "windows" || f.perm == other.perm)
}

func (f original) matches(root *os.Root, path string) bool {
	data, mode, err := readOriginal(root, path)
	return err == nil && f.equal(original{data, mode})
}

func (f original) verify(root *os.Root, path string) error {
	if !f.matches(root, path) {
		return errors.New("setup_target_changed")
	}
	return nil
}

type mutation struct {
	path          string
	before, after original
}

func restore(root *os.Root, writes []mutation) error {
	var first error
	for i := len(writes) - 1; i >= 0; i-- {
		w := writes[i]
		var err error
		switch {
		case !w.after.matches(root, w.path):
			err = errors.New("setup_rollback_target_changed")
		case w.before.data == nil:
			err = root.Remove(w.path)
		default:
			err = initcmd.WriteControlledFile(root, w.path, w.before.data, w.before.perm, func() error {
				return w.after.verify(root, w.path)
			})
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}
