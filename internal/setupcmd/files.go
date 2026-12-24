package setupcmd

import (
	"errors"
	"io"
	"os"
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

func restore(root *os.Root, files map[string]original) error {
	var first error
	for p, f := range files {
		var err error
		if f.data == nil {
			err = root.Remove(p)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		} else {
			err = initcmd.WriteControlledFile(root, p, f.data, f.perm)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}
