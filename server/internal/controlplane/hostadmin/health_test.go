package hostadmin

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const dfOutput = `        Avail Use% IUse% Mounted on
  53687091200  42%    7% /
     31457280  95%     - /boot/efi
            -    -     - /weird
 107374182400  10%    1% /mnt/my data
`

func TestParseDisks(t *testing.T) {
	got := parseDisks(dfOutput)
	want := []Disk{{"/", 53687091200, 42, 7}, {"/boot/efi", 31457280, 95, 0}, {"/mnt/my data", 107374182400, 10, 1}}
	if len(got) != len(want) {
		t.Fatalf("disks = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("disk %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// localRunner runs commands here, with a folder of stand-ins first in PATH.
type localRunner struct{ bin string }

func (l localRunner) Run(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "PATH="+l.bin+":"+os.Getenv("PATH"))
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	return string(out), err
}

func TestDisksOnThisMachine(t *testing.T) {
	// The container's root is an overlay, which is left out; the mounted
	// source or module folder is a disk.
	disks, err := Disks(localRunner{})
	if err != nil {
		t.Skip("no disk is mounted here:", err)
	}
	for _, d := range disks {
		if !strings.HasPrefix(d.Mount, "/") || d.Percent < 0 || d.Percent > 100 {
			t.Errorf("disk = %+v", d)
		}
	}
}

func TestPendingUpdates(t *testing.T) {
	const upgrade = `NOTE: This is only a simulation!
Inst openssl [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])
Inst security-tool [1] (2 Debian:12/stable [amd64])
Inst linux-image-6.1.0-20-amd64 (6.1.85 Debian-Security:12/stable-security [amd64])
Conf openssl (3.0.2 Debian-Security:12/stable-security [amd64])
`
	for _, tc := range []struct {
		name    string
		apt     string // the stand-in's body
		lists   bool
		running string
		kernels []string
		flag    bool
		want    Updates
	}{
		{"two wait", "cat <<'E'\n" + upgrade + "E\n", true, "6.1.0-18-amd64", []string{"6.1.0-18-amd64"}, false, Updates{true, 2, false}},
		{"nothing waits", "echo done\n", true, "6.1.0-18-amd64", []string{"6.1.0-9-amd64", "6.1.0-18-amd64"}, false, Updates{true, 0, false}},
		{"never refreshed lists", "echo done\n", false, "6.1.0-18-amd64", nil, false, Updates{}},
		{"apt fails", "exit 100\n", true, "6.1.0-18-amd64", nil, false, Updates{}},
		{"flag file", "echo done\n", true, "6.1.0-18-amd64", nil, true, Updates{true, 0, true}},
		{"newer kernel", "echo done\n", true, "6.1.0-9-amd64", []string{"6.1.0-9-amd64", "6.1.0-18-amd64"}, false, Updates{true, 0, true}},
		{"newer kernel of another flavour", "echo done\n", true, "6.1.0-9-amd64", []string{"6.1.0-9-amd64", "6.1.0-18-cloud-amd64"}, false, Updates{true, 0, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, boot, lists := filepath.Join(dir, "bin"), filepath.Join(dir, "boot"), filepath.Join(dir, "lists")
			for _, d := range []string{bin, boot, lists} {
				os.Mkdir(d, 0o755)
			}
			os.WriteFile(filepath.Join(bin, "apt-get"), []byte("#!/bin/sh\n"+tc.apt), 0o755)
			os.WriteFile(filepath.Join(bin, "uname"), []byte("#!/bin/sh\necho "+tc.running+"\n"), 0o755)
			for _, k := range tc.kernels {
				os.WriteFile(filepath.Join(boot, "vmlinuz-"+k), nil, 0o644)
			}
			if tc.lists {
				os.WriteFile(filepath.Join(lists, "x_InRelease"), nil, 0o644)
			}
			flag := filepath.Join(dir, "reboot-required")
			if tc.flag {
				os.WriteFile(flag, nil, 0o644)
			}
			got, err := pendingUpdates(localRunner{bin}, boot, flag, lists)
			if err != nil || got != tc.want {
				t.Fatalf("got %+v %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func TestPendingUpdatesWithoutAnAnswer(t *testing.T) {
	if _, err := PendingUpdates(&fakeRunner{}); err == nil {
		t.Fatal("an empty answer is not \"nothing waits\"")
	}
}
