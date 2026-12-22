//go:build linux
// +build linux

package boringproxy

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type procNetEntry struct {
	port  int
	state string
	uid   uint32
	inode string
}

// parseProcNetEntries parses the contents of /proc/net/tcp or /proc/net/tcp6.
func parseProcNetEntries(data string) []procNetEntry {
	entries := []procNetEntry{}
	lines := strings.Split(data, "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		localParts := strings.Split(fields[1], ":")
		if len(localParts) != 2 {
			continue
		}
		port, err := strconv.ParseInt(localParts[1], 16, 32)
		if err != nil {
			continue
		}
		uid, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			continue
		}
		entries = append(entries, procNetEntry{
			port:  int(port),
			state: fields[3],
			uid:   uint32(uid),
			inode: fields[9],
		})
	}
	return entries
}

func processEffectiveUID(pid int) (uint32, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				uid, err := strconv.ParseUint(fields[2], 10, 32)
				if err != nil {
					return 0, err
				}
				return uint32(uid), nil
			}
		}
	}
	return 0, fmt.Errorf("no Uid field in /proc/%d/status", pid)
}

func processPPID(pid int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return strconv.Atoi(fields[1])
			}
		}
	}
	return 0, fmt.Errorf("no PPid field in /proc/%d/status", pid)
}

func processComm(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// isSSHDSessionProcess checks that pid is an sshd/sshd-session per-connection
// process (not the master listener daemon) belonging to the given uid.
func isSSHDSessionProcess(pid int, uid uint32) bool {
	processUID, err := processEffectiveUID(pid)
	if err != nil || processUID != uid {
		return false
	}

	comm := strings.ToLower(processComm(pid))
	if !strings.HasPrefix(comm, "sshd") {
		return false
	}

	// Exclude the master sshd listener daemon and its control/startup
	// invocations. Only per-connection session processes hold forwarded
	// listening sockets.
	cmdlineData, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	cmdline := strings.ReplaceAll(string(cmdlineData), "\x00", " ")
	lowerCmdline := strings.ToLower(cmdline)
	if strings.Contains(lowerCmdline, "listener") || strings.Contains(lowerCmdline, " -d") {
		return false
	}

	ppid, err := processPPID(pid)
	if err != nil || ppid <= 1 {
		return false
	}
	parentComm := strings.ToLower(processComm(ppid))
	if !strings.HasPrefix(parentComm, "sshd") {
		return false
	}

	return true
}

func pidsHoldingInodes(inodes map[string]struct{}, uid uint32) []int {
	pids := []int{}
	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		log.Printf("orphan cleanup: failed to read /proc: %v", err)
		return pids
	}

	for _, entry := range procEntries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}

		processUID, err := processEffectiveUID(pid)
		if err != nil || processUID != uid {
			continue
		}

		fdPath := fmt.Sprintf("/proc/%d/fd", pid)
		fdEntries, err := os.ReadDir(fdPath)
		if err != nil {
			continue
		}

		found := false
		for _, fdEntry := range fdEntries {
			link, err := os.Readlink(filepath.Join(fdPath, fdEntry.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if _, ok := inodes[inode]; ok {
				found = true
				break
			}
		}
		if found {
			pids = append(pids, pid)
		}
	}

	return pids
}

func listeningSocketInodes(port int, uid uint32) (map[string]struct{}, error) {
	inodes := make(map[string]struct{})

	for _, procFile := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procFile)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, entry := range parseProcNetEntries(string(data)) {
			// 0A is TCP_LISTEN.
			if entry.state != "0A" || entry.port != port {
				continue
			}
			if entry.uid != uid {
				continue
			}
			inodes[entry.inode] = struct{}{}
		}
	}

	return inodes, nil
}

// KillOrphanedTunnelListener finds sshd session processes belonging to the
// current user that are listening on port, and terminates them. This is used
// to recover from clients that died without closing their SSH connection,
// leaving an orphaned sshd process holding the tunnel port and causing
// permitlisten to fail on reconnect.
func KillOrphanedTunnelListener(port int) ([]int, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid tunnel port %d", port)
	}

	uid := uint32(os.Geteuid())

	inodes, err := listeningSocketInodes(port, uid)
	if err != nil {
		return nil, err
	}
	if len(inodes) == 0 {
		return []int{}, nil
	}

	killed := []int{}
	for _, pid := range pidsHoldingInodes(inodes, uid) {
		if pid == os.Getpid() {
			continue
		}
		if !isSSHDSessionProcess(pid, uid) {
			log.Printf("orphan cleanup: refusing to kill non-sshd process %d holding tunnel port %d", pid, port)
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
			if err == syscall.ESRCH {
				continue
			}
			log.Printf("orphan cleanup: failed to terminate sshd pid %d on port %d: %v", pid, port, err)
			continue
		}
		log.Printf("orphan cleanup: terminated orphaned sshd pid %d holding tunnel port %d", pid, port)
		killed = append(killed, pid)
	}

	return killed, nil
}
