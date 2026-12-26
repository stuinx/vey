package webui

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stuinx/vey/internal/backup"
	"github.com/stuinx/vey/internal/state"
)

const (
	backupUploadLimit = 10 << 20
	webSnapshotName   = "web-state.json"
	demoSnapshotName  = "demo-state.json"
)

func snapshotZIP(name string, data []byte) ([]byte, error) {
	var buffer bytes.Buffer
	zw := zip.NewWriter(&buffer)
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(0600)
	entry, err := zw.CreateHeader(header)
	if err != nil {
		return nil, err
	}
	if _, err := entry.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func openSnapshot(data []byte, name string) ([]byte, bool, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false, invalidInput
	}
	for _, file := range z.File {
		path := strings.TrimSuffix(file.Name, "/")
		if !fs.ValidPath(path) || path == "." || strings.ContainsAny(path, "\\:\x00\r\n\t") || file.Mode()&os.ModeSymlink != 0 {
			return nil, false, invalidInput
		}
	}
	for _, file := range z.File {
		if file.Name != name {
			continue
		}
		if len(z.File) != 1 || !file.Mode().IsRegular() || file.UncompressedSize64 > backupUploadLimit {
			return nil, true, invalidInput
		}
		r, err := file.Open()
		if err != nil {
			return nil, true, invalidInput
		}
		defer r.Close()
		content, err := io.ReadAll(io.LimitReader(r, backupUploadLimit+1))
		if err != nil || len(content) > backupUploadLimit {
			return nil, true, invalidInput
		}
		return content, true, nil
	}
	return nil, false, nil
}

func (a liveDashboard) Backup(context.Context) ([]byte, error) {
	data, err := a.WebSnapshot()
	if err != nil {
		return nil, err
	}
	return snapshotZIP(webSnapshotName, data)
}

func (a liveDashboard) Restore(ctx context.Context, data []byte) error {
	snapshot, found, err := openSnapshot(data, webSnapshotName)
	if err != nil {
		return err
	}
	if found {
		return a.RestoreWebSnapshot(ctx, snapshot)
	}
	dir := filepath.Dir(a.Txn.StatePath)
	work, err := os.MkdirTemp(dir, ".web-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	path := filepath.Join(work, "upload.zip")
	if err := state.WriteAtomic(path, data, 0600); err != nil {
		return err
	}
	if err := backup.Restore(path, dir); err != nil {
		return err
	}
	return a.Apply(ctx)
}

func downloadBackup(a operations) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := a.Backup(r.Context())
		if err != nil {
			failure(w, http.StatusServiceUnavailable, "无法导出配置备份")
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="vey-backup.zip"`)
		http.ServeContent(w, r, "vey-backup.zip", time.Time{}, bytes.NewReader(data))
	}
}

func uploadBackup(a operations) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil && r.Header.Get("Content-Type") != "" {
			failure(w, http.StatusBadRequest, "上传格式无效")
			return
		}
		limit := int64(backupUploadLimit)
		if media == "multipart/form-data" {
			limit += 64 << 10
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		var data []byte
		if media == "multipart/form-data" {
			data, err = readMultipartBackup(r)
		} else {
			data, err = io.ReadAll(r.Body)
		}
		var tooLarge *http.MaxBytesError
		if len(data) > backupUploadLimit || errors.As(err, &tooLarge) {
			failure(w, http.StatusRequestEntityTooLarge, "备份不得超过 10 MB")
			return
		}
		if err != nil || len(data) == 0 {
			failure(w, http.StatusBadRequest, "请上传有效的 ZIP 备份")
			return
		}
		mutation(w, a.Restore(r.Context(), data))
	}
}

func readMultipartBackup(r *http.Request) ([]byte, error) {
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, err
	}
	var data []byte
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return data, nil
		}
		if err != nil {
			return nil, err
		}
		if part.FormName() != "file" || part.FileName() == "" || data != nil {
			return nil, invalidInput
		}
		data, err = io.ReadAll(io.LimitReader(part, backupUploadLimit+1))
		if err != nil || len(data) > backupUploadLimit {
			return data, err
		}
		part.Close()
	}
}
