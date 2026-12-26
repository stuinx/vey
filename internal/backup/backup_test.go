package backup

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stuinx/vey/internal/state"
)

const goodState = `{"schemaVersion":2,"role":"client","client":{"lanInterface":"eth0","lanCidr":"192.168.1.1/24"}}`

func TestBackupRoundTrip(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	files := map[string]string{"state.json": goodState, "ssl/fullchain.pem": "chain", "ssl/privkey.pem": "key",
		"wg/server.key": "wg-key", "cert-sync.tsv": "host\tvalue\n"}
	for name, body := range files {
		if err := state.WriteAtomic(filepath.Join(src, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "backup.zip")
	if err := Create(src, out); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("archive must be 0600")
	}
	if err := Restore(out, dst); err != nil {
		t.Fatal(err)
	}
	for name, want := range files {
		target := filepath.Join(dst, name)
		data, err := os.ReadFile(target)
		if err != nil || string(data) != want {
			t.Fatalf("incorrect restored file %s", name)
		}
		if info, err := os.Stat(target); err != nil || info.Mode().Perm() != fileMode(name) {
			t.Fatalf("wrong mode on %s", name)
		}
	}
	if err := os.Symlink(filepath.Join(src, "state.json"), filepath.Join(src, "wg", "link")); err != nil {
		t.Fatal(err)
	}
	if err := Create(src, out); err == nil {
		t.Fatal("backup accepted a symlink")
	}
}

func TestRestoreRejectsUnsafeEntriesBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name, path, stateJSON string
		mode                  os.FileMode
	}{
		{"traversal", "ssl/../other", goodState, 0600},
		{"absolute", "/outside", goodState, 0600},
		{"backslash", `ssl\outside`, goodState, 0600},
		{"unexpected", "rules/extra", goodState, 0600},
		{"symlink", "wg/link", goodState, os.ModeSymlink | 0777},
		{"duplicate", "state.json", goodState, 0600},
		{"invalid state", "wg/valid", `{}`, 0600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "in.zip")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			w := zip.NewWriter(f)
			for i, name := range []string{"state.json", tc.path} {
				h := &zip.FileHeader{Name: name}
				h.SetMode(0600)
				body := tc.stateJSON
				if i == 1 {
					h.SetMode(tc.mode)
					body = "outside"
				}
				entry, err := w.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := entry.Write([]byte(body)); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(dir, "dst")
			old := filepath.Join(dst, "state.json")
			if err := state.WriteAtomic(old, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := Restore(path, dst); err == nil {
				t.Fatal("restore accepted malformed archive")
			}
			if data, err := os.ReadFile(old); err != nil || string(data) != "old" {
				t.Fatal("invalid archive changed the destination")
			}
		})
	}
}
