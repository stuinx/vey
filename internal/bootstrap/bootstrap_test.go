package bootstrap

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

var elf = []byte{0x7f, 'E', 'L', 'F', 0x01, 0x02}

func zipAsset(t *testing.T, executable string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	file, err := archive.Create(executable)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testOptions(t *testing.T) Options {
	t.Helper()
	t.Setenv("VEY_MIRROR_PREFIX", "")
	t.Setenv("VEY_OFFLINE_DIR", "")
	root := t.TempDir()
	return Options{Arch: "amd64", OSID: "debian", EtcDir: root, BinDir: filepath.Join(root, "bin"),
		LockPaths: []string{filepath.Join(root, "dpkg.lock")}, Now: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
		Runner: func(_ context.Context, name string, args ...string) error {
			t.Fatalf("unexpected host command %s %v", name, args)
			return nil
		}, HTTPClient: &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
			t.Fatalf("unexpected request %s", req.URL)
			return nil, errors.New("unexpected download")
		})}}
}

func TestEnsureRoleDependencies(t *testing.T) {
	xray := zipAsset(t, "xray", elf)
	mosdns := zipAsset(t, "mosdns", elf)
	for _, row := range []struct {
		name, role, engine, distro string
		noDoH, rproxy, hasNFT      bool
		packages, downloads        []string
	}{
		{name: "server", role: "server", packages: []string{"nginx", "ca-certificates", "unbound"}, downloads: []string{"xray"}},
		{name: "server no DoH", role: "server", noDoH: true, packages: []string{"nginx", "ca-certificates"}, downloads: []string{"xray"}},
		{name: "client Alpine", role: "client", distro: "alpine", packages: []string{"nftables", "iproute2", "ca-certificates"}, downloads: []string{"xray", "mosdns"}},
		{name: "landing", role: "landing", packages: []string{"ca-certificates"}, downloads: []string{"xray"}},
		{name: "auto with nft", role: "relay", engine: "auto", hasNFT: true},
		{name: "auto without nft", role: "relay", engine: "auto", packages: []string{"nftables"}, downloads: []string{"xray"}},
		{name: "explicit nft with RproxyS", role: "relay", engine: "nft", hasNFT: true, rproxy: true, downloads: []string{"xray"}},
		{name: "explicit xray", role: "relay", engine: "xray", downloads: []string{"xray"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			opts := testOptions(t)
			opts.NoDoH, opts.RelayEngine, opts.RelayRproxyS = row.noDoH, row.engine, row.rproxy
			if row.distro != "" {
				opts.OSID = row.distro
			}
			opts.LookPath = func(name string) (string, error) {
				if name == "curl" || name == "nft" && row.hasNFT {
					return "/test/" + name, nil
				}
				return "", exec.ErrNotFound
			}
			var calls []string
			opts.Runner = func(_ context.Context, name string, args ...string) error {
				calls = append(calls, strings.Join(append([]string{name}, args...), " "))
				return nil
			}
			var downloads []string
			opts.HTTPClient.Transport = transport(func(req *http.Request) (*http.Response, error) {
				var data []byte
				switch filepath.Base(req.URL.Path) {
				case "Xray-linux-64.zip":
					downloads, data = append(downloads, "xray"), xray
				case "Xray-linux-64.zip.dgst":
					data = fmt.Appendf(nil, "SHA2-256= %x\n", sha256.Sum256(xray))
				case "mosdns-linux-amd64.zip":
					downloads, data = append(downloads, "mosdns"), mosdns
				default:
					t.Fatalf("unexpected asset: %s", req.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
			})
			if err := EnsureRole(context.Background(), row.role, opts); err != nil {
				t.Fatal(err)
			}
			var wantCalls []string
			if len(row.packages) != 0 {
				pkgs := strings.Join(row.packages, " ")
				wantCalls = []string{"apt-get update", "apt-get install -y --no-install-recommends " + pkgs}
				if row.distro == "alpine" {
					wantCalls = []string{"apk add --no-cache " + pkgs}
				}
			}
			if !reflect.DeepEqual(calls, wantCalls) || !reflect.DeepEqual(downloads, row.downloads) {
				t.Fatalf("calls = %v, downloads = %v; want %v and %v", calls, downloads, wantCalls, row.downloads)
			}
		})
	}
}

func TestMirrorAndInstalledBinaries(t *testing.T) {
	opts := testOptions(t)
	t.Setenv("VEY_MIRROR_PREFIX", "https://mirror.example/cache/")
	var out bytes.Buffer
	opts.Out = &out
	opts.Now = func() time.Time { return time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC) }
	opts.Arch, opts.RelayEngine = "arm64", "xray"
	zip := zipAsset(t, "xray", elf)
	want := "https://mirror.example/cache/https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-arm64-v8a.zip"
	var requests []string
	opts.HTTPClient.Transport = transport(func(req *http.Request) (*http.Response, error) {
		url := req.URL.String()
		requests = append(requests, url)
		var data []byte
		switch url {
		case want:
			data = zip
		case want + ".dgst":
			data = fmt.Appendf(nil, "SHA2-256(Xray-linux-arm64-v8a.zip)= %x\n", sha256.Sum256(zip))
		default:
			t.Fatalf("unexpected mirror request %s", url)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	if err := EnsureRole(context.Background(), "relay", opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "2025") || len(requests) != 2 {
		t.Fatalf("expected a clock warning and two mirror requests, got %q and %v", out.String(), requests)
	}
	opts.LookPath = func(name string) (string, error) {
		if name == filepath.Join(opts.BinDir, "xray") {
			return name, nil
		}
		return "", exec.ErrNotFound
	}
	if err := EnsureRole(context.Background(), "relay", opts); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 {
		t.Fatal("already-installed executable triggered another download")
	}
}

func TestOfflineVerificationAndAtomicInstall(t *testing.T) {
	for _, row := range []struct {
		name           string
		data           []byte
		raw, badDigest bool
	}{
		{name: "valid ZIP", data: elf},
		{name: "valid raw", data: elf, raw: true},
		{name: "wrong digest", data: elf, badDigest: true},
		{name: "not ELF", data: []byte("not an executable")},
	} {
		t.Run(row.name, func(t *testing.T) {
			opts := testOptions(t)
			opts.RelayEngine = "xray"
			offline := t.TempDir()
			t.Setenv("VEY_OFFLINE_DIR", offline)
			name, payload := "Xray-linux-64.zip", zipAsset(t, "xray", row.data)
			if row.raw {
				name, payload = "xray-linux-amd64", row.data
			}
			digest := sha256.Sum256(payload)
			if row.badDigest {
				digest[0] ^= 1
			}
			for file, data := range map[string][]byte{name: payload, name + ".dgst": fmt.Appendf(nil, "SHA2-256= %x\n", digest)} {
				if err := os.WriteFile(filepath.Join(offline, file), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(opts.BinDir, 0700); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(opts.BinDir, "xray")
			if err := os.WriteFile(dst, []byte("previous"), 0600); err != nil {
				t.Fatal(err)
			}
			err := EnsureRole(context.Background(), "relay", opts)
			got, readErr := os.ReadFile(dst)
			if readErr != nil {
				t.Fatal(readErr)
			}
			info, statErr := os.Stat(dst)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if row.badDigest || !bytes.Equal(row.data, elf) {
				if err == nil || string(got) != "previous" || info.Mode().Perm() != 0600 {
					t.Fatal("invalid input replaced the existing executable")
				}
			} else if err != nil || !bytes.Equal(got, elf) || info.Mode().Perm() != 0755 {
				t.Fatalf("unexpected installed executable: %v", err)
			}
			items, err := os.ReadDir(opts.BinDir)
			if err != nil || len(items) != 1 {
				t.Fatal("temporary installation files were left behind")
			}
		})
	}
}

func TestDebianWaitsForPOSIXLock(t *testing.T) {
	opts := testOptions(t)
	lock := opts.LockPaths[0]
	if err := os.WriteFile(lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPOSIXLockHelper$")
	cmd.Env = append(os.Environ(), "VEY_TEST_PACKAGE_LOCK="+lock)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = input.Close()
		_ = cmd.Wait()
	}()
	ready := make([]byte, 1)
	if _, err := io.ReadFull(output, ready); err != nil || ready[0] != 'L' {
		t.Fatalf("lock holder did not start: %v", err)
	}
	opts.MaxLockWait = time.Millisecond
	err = EnsureRole(context.Background(), "landing", opts)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected lock timeout without calling apt: %v", err)
	}
}

func TestPOSIXLockHelper(t *testing.T) {
	path := os.Getenv("VEY_TEST_PACKAGE_LOCK")
	if path == "" {
		return
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart}
	if err := syscall.FcntlFlock(file.Fd(), syscall.F_SETLK, &lock); err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprint(os.Stdout, "L")
	_, _ = io.Copy(io.Discard, os.Stdin)
}
