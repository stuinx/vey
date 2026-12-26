package kernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKernelInstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(path, []byte("ID=debian\nVERSION_CODENAME=\"trixie\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, kind, variant, arch, virt, pkg string
		container                            bool
	}{
		{"zabbly arm64", "zabbly", "", "arm64", "kvm", "linux-zabbly", false},
		{"xanmod default", "xanmod", "", "amd64", "kvm", "linux-xanmod-x64v3", false},
		{"xanmod specific", "xanmod", "x64v2", "amd64", "kvm", "linux-xanmod-x64v2", false},
		{"container", "zabbly", "", "amd64", "lxc", "", true},
		{"bare metal", "zabbly", "", "amd64", "none", "", false},
		{"wrong arch", "xanmod", "", "arm64", "kvm", "", false},
		{"wrong variant", "xanmod", "unexpected", "amd64", "kvm", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{OSReleasePath: path, Arch: tc.arch, Detect: func(context.Context) (string, bool, error) { return tc.virt, tc.container, nil }}
			info := opts.Status(context.Background())
			if info.Distro != "debian" || info.Codename != "trixie" || info.Container != tc.container {
				t.Fatal("incorrect detected platform")
			}
			var steps []string
			run := func(_ context.Context, name string, args ...string) error {
				steps = append(steps, name+" "+strings.Join(args, " "))
				switch name {
				case "curl", "gpg":
					for i, arg := range args {
						if arg == "--output" {
							return os.WriteFile(args[i+1], []byte("mock key"), 0600)
						}
					}
				case "install":
					if strings.Contains(args[len(args)-1], "sources.list.d") {
						body, err := os.ReadFile(args[len(args)-2])
						if err != nil || !strings.Contains(string(body), "/etc/apt/keyrings/") {
							t.Fatal("repository lacks signed-by binding")
						}
					}
				}
				return nil
			}
			err := opts.Install(context.Background(), tc.kind, tc.variant, run)
			if tc.pkg == "" {
				if err == nil || len(steps) != 0 {
					t.Fatal("unsafe install invoked commands")
				}
				return
			}
			if err != nil || len(steps) < 5 || steps[len(steps)-1] != "apt-get install -y "+tc.pkg {
				t.Fatalf("wrong install plan: %v", err)
			}
		})
	}
}
