package backup

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

const maxSize = 64 << 20
const maxEntries = 4096

func allowed(name string, dir bool) bool {
	if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:\x00\r\n\t") {
		return false
	}
	first, _, nested := strings.Cut(name, "/")
	switch first {
	case "state.json", "cert-sync.tsv":
		return !nested && !dir
	case "ssl", "wg":
		return nested || dir
	}
	return false
}

func fileMode(name string) os.FileMode {
	if strings.HasPrefix(name, "ssl/") && (filepath.Base(name) == "fullchain.pem" || strings.HasSuffix(filepath.Base(name), "-fullchain.pem")) {
		return 0644
	}
	return 0600
}

func Create(etcDir, outZip string) error {
	root, err := os.OpenRoot(etcDir)
	if err != nil {
		return err
	}
	defer root.Close()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	remaining, entries := int64(maxSize), 0
	for _, name := range []string{"state.json", "cert-sync.tsv", "ssl", "wg"} {
		if info, err := root.Lstat(name); errors.Is(err, fs.ErrNotExist) && name != "state.json" {
			continue
		} else if err != nil {
			return err
		} else if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("backup sources must not be symlinks")
		}
		err := fs.WalkDir(root.FS(), name, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			entries++
			if entries > maxEntries || !allowed(path, entry.IsDir()) {
				return errors.New("invalid backup source or too many entries")
			}
			if entry.IsDir() {
				return nil
			}
			if !entry.Type().IsRegular() {
				return errors.New("backup sources must be regular files")
			}
			file, err := root.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil || !info.Mode().IsRegular() || info.Size() > remaining {
				return errors.New("invalid backup source file or size")
			}
			header := &zip.FileHeader{Name: path, Method: zip.Deflate}
			header.SetMode(fileMode(path))
			dst, err := writer.CreateHeader(header)
			if err != nil {
				return err
			}
			n, err := io.Copy(dst, io.LimitReader(file, remaining+1))
			remaining -= n
			if remaining < 0 {
				return errors.New("backup exceeds size limit")
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return state.WriteAtomic(outZip, output.Bytes(), 0600)
}

func Restore(inZip, etcDir string) error {
	dir, err := filepath.Abs(etcDir)
	if err != nil {
		return err
	}
	archive, err := zip.OpenReader(inZip)
	if err != nil {
		if archive != nil {
			archive.Close()
		}
		return err
	}
	defer archive.Close()
	if len(archive.File) > maxEntries {
		return errors.New("backup contains too many entries")
	}

	scratch, err := os.MkdirTemp("", "vey-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	var targets []txn.Target
	seen := make(map[string]bool)
	remaining := int64(maxSize)
	for _, entry := range archive.File {
		isDir := entry.Mode().IsDir()
		name := entry.Name
		if isDir {
			name = strings.TrimSuffix(name, "/")
		}
		if !allowed(name, isDir) || seen[name] || (!isDir && !entry.Mode().IsRegular()) {
			return errors.New("backup contains an invalid or duplicate entry")
		}
		seen[name] = true
		if err := checkDestination(dir, name, isDir); err != nil {
			return err
		}
		if isDir {
			continue
		}
		if entry.UncompressedSize64 > uint64(remaining) {
			return errors.New("backup exceeds size limit")
		}
		src, err := entry.Open()
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(io.LimitReader(src, remaining+1))
		src.Close()
		if readErr != nil {
			return readErr
		}
		remaining -= int64(len(data))
		if remaining < 0 {
			return errors.New("backup exceeds size limit")
		}
		mode := fileMode(name)
		if err := state.WriteAtomic(filepath.Join(scratch, name), data, mode); err != nil {
			return err
		}
		targets = append(targets, txn.Target{Path: filepath.Join(dir, name), Content: data, Mode: mode})
	}
	if _, err := state.Load(filepath.Join(scratch, "state.json")); err != nil {
		return errors.New("backup must contain a valid state.json")
	}
	return txn.ReplaceFiles(dir, targets)
}

func checkDestination(dir, name string, directory bool) error {
	path := dir
	parts := strings.Split(name, "/")
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			path = filepath.Join(path, parts[i])
		}
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		expectDir := i < len(parts)-1 || directory
		if (expectDir && !info.IsDir()) || (!expectDir && !info.Mode().IsRegular()) {
			return errors.New("restore target must be a real directory or regular file")
		}
	}
	return nil
}
