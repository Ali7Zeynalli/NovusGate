package hostadmin

import (
	"fmt"
	"strconv"
	"strings"
)

// Disk is how full one mounted file system is.
type Disk struct {
	Mount        string
	Free         uint64 // bytes a normal program can still write
	Percent      int    // of the space
	InodePercent int    // of the files it can hold; 0 when it has no such limit
}

// Disks lists the host's own disks: no network, memory or read-only image
// file systems (snaps are always 100% full), and no Docker layers, which
// lie on a disk already in the list.
func Disks(r Runner) ([]Disk, error) {
	args := []string{"20", "df", "-l", "-B1", "--output=avail,pcent,ipcent,target"}
	for _, fs := range []string{"tmpfs", "devtmpfs", "ramfs", "overlay", "squashfs", "iso9660", "efivarfs", "fuse.snapfuse"} {
		args = append(args, "-x", fs)
	}
	// df fails as a whole when one mount cannot be read; the others count.
	out, err := r.Run("", "timeout", args...)
	disks := parseDisks(out)
	if len(disks) == 0 {
		if err == nil {
			err = fmt.Errorf("no disks in its answer")
		}
		return nil, fmt.Errorf("df: %w", err)
	}
	return disks, nil
}

func parseDisks(out string) []Disk {
	var disks []Disk
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		free, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue // the header
		}
		used, err := strconv.Atoi(strings.TrimSuffix(f[1], "%"))
		if err != nil {
			continue // "-": it has no size
		}
		inodes, _ := strconv.Atoi(strings.TrimSuffix(f[2], "%")) // "-" on vfat and btrfs
		disks = append(disks, Disk{Mount: strings.Join(f[3:], " "), Free: free, Percent: used, InodePercent: inodes})
	}
	return disks
}

// Updates is what waits on the host.
type Updates struct {
	Known    bool // the package lists could be read (apt only)
	Security int  // security updates not installed yet
	Reboot   bool // an installed update waits for a reboot
}

// updatesScript is the check the Center's security overview makes
// (scripts/security-check.sh there), measured on Debian 12 and Ubuntu 22.04
// and 24.04: apt is only simulated and takes no lock, and a newer installed
// kernel of the running flavour says "reboot" where the flag file is not
// written. Arguments: the boot folder, the flag file and the package lists.
const updatesScript = `boot="${1:-/boot}" flag="${2:-/var/run/reboot-required}" lists="${3:-/var/lib/apt/lists}"
updates=unknown reboot=no
if command -v apt-get > /dev/null 2>&1 && ls "$lists"/*Release > /dev/null 2>&1; then
  if out="$(LC_ALL=C timeout 120 apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade 2> /dev/null)"; then
    updates="$(printf '%s\n' "$out" | grep -E '^Inst ' | grep -ciE '\([^)]*security')"
  fi
fi
[ -f "$flag" ] && reboot=yes
running="$(uname -r)"
flavour() { printf '%s\n' "$1" | sed -E 's/^[^-]+(-[0-9]+)?-//'; }
if [ -e "$boot/vmlinuz-$running" ]; then
  mine="$(flavour "$running")"
  newest="$(for f in "$boot"/vmlinuz-*"-$mine"; do
    f="${f##*/vmlinuz-}"
    if [ "$(flavour "$f")" = "$mine" ]; then printf '%s\n' "$f"; fi
  done | sort -V | tail -n 1)"
  [ -n "$newest" ] && [ "$newest" != "$running" ] && reboot=yes
fi
echo "updates=$updates"
echo "reboot=$reboot"
`

// PendingUpdates reads what waits on the host; nothing is changed.
func PendingUpdates(r Runner) (Updates, error) {
	return pendingUpdates(r)
}

func pendingUpdates(r Runner, args ...string) (Updates, error) {
	out, err := r.Run(updatesScript, "sh", append([]string{"-s", "--"}, args...)...)
	if err != nil {
		return Updates{}, fmt.Errorf("updates check: %w", err)
	}
	kv := keyValues(out)
	if kv["reboot"] == "" {
		return Updates{}, fmt.Errorf("updates check: no answer")
	}
	u := Updates{Reboot: kv["reboot"] == "yes"}
	if n, err := strconv.Atoi(kv["updates"]); err == nil {
		u.Known, u.Security = true, n
	}
	return u, nil
}
