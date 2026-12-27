package bootstrap

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/stuinx/vey/internal/state"
)

type Runner func(context.Context, string, ...string) error

type Options struct {
	Runner       Runner
	HTTPClient   *http.Client
	LookPath     func(string) (string, error)
	Out          io.Writer
	Arch         string
	OSID         string
	Now          func() time.Time
	EtcDir       string
	BinDir       string
	LockPaths    []string
	NoDoH        bool
	RelayEngine  string
	RelayRproxyS bool
	MirrorPrefix string
	OfflineDir   string
	MaxLockWait  time.Duration
}

type systemPackage struct {
	name, executable string
}

var (
	nginx   = systemPackage{"nginx", "nginx"}
	unbound = systemPackage{"unbound", "unbound"}
	ca      = systemPackage{"ca-certificates", ""}
	curl    = systemPackage{"curl", "curl"}
	nft     = systemPackage{"nftables", "nft"}
	iproute = systemPackage{"iproute2", "ip"}
)

// EnsureRole prepares missing runtime dependencies for role.
func EnsureRole(ctx context.Context, role string, opts Options) error {
	opts.defaults()
	if opts.Now().Year() < 2025 {
		fmt.Fprintln(opts.Out, "warning: system clock is earlier than 2025; check the clock if HTTPS fails")
	}
	var packages []systemPackage
	var needXray, needMosdns bool
	switch role {
	case "server":
		packages = []systemPackage{nginx, ca, curl}
		if !opts.NoDoH {
			packages = append(packages, unbound)
		}
		needXray = true
	case "client":
		packages, needXray, needMosdns = []systemPackage{nft, iproute, ca, curl}, true, true
	case "landing":
		packages, needXray = []systemPackage{ca}, true
	case "relay":
		switch opts.RelayEngine {
		case "", "auto", "nft":
			packages = []systemPackage{nft}
		case "xray":
			needXray = true
		default:
			return errors.New("invalid relay engine")
		}
	default:
		return errors.New("invalid bootstrap role")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := opts.installPackages(ctx, packages); err != nil {
		return err
	}
	if role == "relay" {
		needXray = needXray || opts.RelayRproxyS || !opts.has("nft")
	}
	if needXray && !opts.hasBinary("xray") {
		if err := opts.installBinary(ctx, "xray"); err != nil {
			return fmt.Errorf("install xray: %w", err)
		}
	}
	if needMosdns && !opts.hasBinary("mosdns") {
		if err := opts.installBinary(ctx, "mosdns"); err != nil {
			return fmt.Errorf("install mosdns: %w", err)
		}
	}
	return nil
}

func (o *Options) defaults() {
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.Runner == nil {
		o.Runner = func(ctx context.Context, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdout, cmd.Stderr = o.Out, o.Out
			return cmd.Run()
		}
	}
	if o.LookPath == nil {
		o.LookPath = exec.LookPath
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Arch == "" {
		o.Arch = runtime.GOARCH
	}
	if o.EtcDir == "" {
		o.EtcDir = "/etc"
	}
	if o.BinDir == "" {
		o.BinDir = "/usr/local/bin"
	}
	if o.LockPaths == nil {
		o.LockPaths = []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"}
	}
	if o.MaxLockWait <= 0 {
		o.MaxLockWait = 60 * time.Second
	}
	if o.OfflineDir == "" {
		o.OfflineDir = os.Getenv("VEY_OFFLINE_DIR")
	}
	if o.MirrorPrefix == "" {
		o.MirrorPrefix = os.Getenv("VEY_MIRROR_PREFIX")
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || req.URL.Scheme != "https" {
				return errors.New("unsafe release download redirect")
			}
			return nil
		}}
	}
}

func (o Options) has(name string) bool {
	_, err := o.LookPath(name)
	return err == nil
}

func (o Options) hasBinary(name string) bool {
	return o.has(filepath.Join(o.BinDir, name)) || o.has(name)
}

func (o Options) installPackages(ctx context.Context, packages []systemPackage) error {
	var missing []string
	for _, pkg := range packages {
		if pkg == ca {
			bundle, err := os.Stat(filepath.Join(o.EtcDir, "ssl/certs/ca-certificates.crt"))
			if err == nil && bundle.Mode().IsRegular() && bundle.Size() > 0 {
				continue
			}
		} else if o.has(pkg.executable) {
			continue
		}
		missing = append(missing, pkg.name)
	}
	if len(missing) == 0 {
		return nil
	}
	osID := o.OSID
	if osID == "" {
		data, err := os.ReadFile(filepath.Join(o.EtcDir, "os-release"))
		if err != nil {
			return errors.New("cannot read /etc/os-release")
		}
		for _, line := range strings.Split(string(data), "\n") {
			if value, ok := strings.CutPrefix(line, "ID="); ok {
				osID = strings.Trim(strings.TrimSpace(value), "\"'")
				break
			}
		}
	}
	switch osID {
	case "debian":
		if err := o.waitForPackageLocks(ctx); err != nil {
			return err
		}
		if err := o.Runner(ctx, "apt-get", "update"); err != nil {
			return fmt.Errorf("apt-get update: %w", err)
		}
		if err := o.waitForPackageLocks(ctx); err != nil {
			return err
		}
		if err := o.Runner(ctx, "apt-get", append([]string{"install", "-y", "--no-install-recommends"}, missing...)...); err != nil {
			return fmt.Errorf("apt-get install: %w", err)
		}
	case "alpine":
		if err := o.Runner(ctx, "apk", append([]string{"add", "--no-cache"}, missing...)...); err != nil {
			return fmt.Errorf("apk add: %w", err)
		}
	default:
		return errors.New("runtime packages require Debian or Alpine")
	}
	return nil
}

func (o Options) waitForPackageLocks(ctx context.Context) error {
	wait, cancel := context.WithTimeout(ctx, o.MaxLockWait)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := wait.Err(); err != nil {
			return fmt.Errorf("waiting for apt/dpkg locks: %w", err)
		}
		busy := false
		for _, path := range o.LockPaths {
			locked, err := packageLocked(path)
			if err != nil {
				return fmt.Errorf("check package lock %s: %w", path, err)
			}
			if locked {
				busy = true
				break
			}
		}
		if !busy {
			return nil
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("waiting for apt/dpkg locks: %w", wait.Err())
		case <-ticker.C:
		}
	}
}

func packageLocked(path string) (bool, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("package lock is not a regular file")
	}
	lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart}
	// Debian's package managers use POSIX record locks, not flock locks.
	err = syscall.FcntlFlock(file.Fd(), syscall.F_GETLK, &lock)
	return lock.Type != syscall.F_UNLCK, err
}

const maxReleaseSize = 128 << 20

func (o Options) installBinary(ctx context.Context, name string) error {
	var asset, repository string
	switch o.Arch {
	case "amd64":
		asset = "Xray-linux-64.zip"
	case "arm64":
		asset = "Xray-linux-arm64-v8a.zip"
	default:
		return errors.New("runtime binaries are available only for amd64 and arm64")
	}
	if name == "xray" {
		repository = "XTLS/Xray-core"
	} else {
		asset, repository = "mosdns-linux-"+o.Arch+".zip", "IrineSistiana/mosdns"
	}
	endpoint := "https://github.com/" + repository + "/releases/latest/download/" + asset
	var payload, digest []byte
	var err error
	raw := false
	if o.OfflineDir != "" {
		path := filepath.Join(o.OfflineDir, asset)
		payload, err = localFile(path, maxReleaseSize)
		if errors.Is(err, os.ErrNotExist) {
			path = filepath.Join(o.OfflineDir, name+"-linux-"+o.Arch)
			payload, err = localFile(path, maxReleaseSize)
			if errors.Is(err, os.ErrNotExist) {
				path = filepath.Join(o.OfflineDir, name)
				payload, err = localFile(path, maxReleaseSize)
			}
			raw = true
		}
		if err == nil && name == "xray" {
			digest, err = localFile(path+".dgst", 8192)
		}
	} else {
		payload, err = o.download(ctx, endpoint, maxReleaseSize)
		if err == nil && name == "xray" {
			digest, err = o.download(ctx, endpoint+".dgst", 8192)
		}
	}
	if err != nil {
		return err
	}
	if name == "xray" && !matchesSHA256(payload, digest) {
		return errors.New("missing, invalid or mismatched Xray SHA256 checksum")
	}
	if !raw {
		payload, err = extractBinary(payload, name)
		if err != nil {
			return err
		}
	}
	if !bytes.HasPrefix(payload, []byte{0x7f, 'E', 'L', 'F'}) {
		return errors.New("runtime executable is not an ELF file")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return state.WriteAtomic(filepath.Join(o.BinDir, name), payload, 0755)
}

func matchesSHA256(data, digest []byte) bool {
	sum := sha256.Sum256(data)
	var found bool
	for _, line := range strings.Split(string(digest), "\n") {
		label, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		label = strings.TrimSpace(label)
		if !ok || !(label == "SHA2-256" || strings.HasPrefix(label, "SHA2-256(") && strings.HasSuffix(label, ")")) {
			continue
		}
		expected, err := hex.DecodeString(strings.TrimSpace(value))
		if found || err != nil || !bytes.Equal(sum[:], expected) {
			return false
		}
		found = true
	}
	return found
}

func extractBinary(payload []byte, name string) ([]byte, error) {
	archive, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return nil, errors.New("invalid runtime ZIP")
	}
	var binary *zip.File
	for _, entry := range archive.File {
		if entry.Name == name {
			if binary != nil || !entry.Mode().IsRegular() || entry.UncompressedSize64 > maxReleaseSize {
				return nil, errors.New("invalid executable entry in runtime ZIP")
			}
			binary = entry
		}
	}
	if binary == nil {
		return nil, errors.New("runtime ZIP does not contain the executable")
	}
	reader, err := binary.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return readLimited(reader, maxReleaseSize)
}

func localFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readLimited(file, limit)
}

func (o Options) download(ctx context.Context, endpoint string, limit int64) ([]byte, error) {
	if o.MirrorPrefix != "" {
		mirror := strings.TrimRight(o.MirrorPrefix, "/") + "/" + endpoint
		if data, err := o.fetch(ctx, mirror, limit); err == nil {
			return data, nil
		}
	}
	return o.fetch(ctx, endpoint, limit)
}

func (o Options) fetch(ctx context.Context, endpoint string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil {
		return nil, errors.New("invalid HTTPS release URL")
	}
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("release download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release download returned HTTP %d", resp.StatusCode)
	}
	return readLimited(resp.Body, limit)
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, errors.New("runtime asset exceeds size limit")
	}
	return data, err
}
