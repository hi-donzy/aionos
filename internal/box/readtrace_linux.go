//go:build linux

package box

import (
	"bytes"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"

	"github.com/hi-donzy/aionos/internal/tree"
)

const readTraceWatchMask uint32 = syscall.IN_OPEN | syscall.IN_ACCESS | syscall.IN_CREATE | syscall.IN_MOVED_TO

func canTrackReads(driver Driver) bool {
	cd, ok := driver.(*ContainerDriver)
	if !ok || cd == nil {
		return false
	}
	return (!cd.AllowHostFS && cd.RootFSPath != "") || cd.TrackReads
}

type workspaceReadTracker struct {
	fd       int
	epfd     int
	wakeR    int
	wakeW    int
	rootDir  string
	wdToRel  map[int32]string
	relToWD  map[string]int32
	reads    map[string]struct{}
	known    bool
	buf      []byte
	doneCh   chan struct{}
	stopOnce sync.Once
}

func startWorkspaceReadTracker(workDir string) *workspaceReadTracker {
	t := &workspaceReadTracker{
		fd:    -1,
		epfd:  -1,
		wakeR: -1,
		wakeW: -1,
	}
	rootDir, err := filepath.Abs(workDir)
	if err != nil {
		return t
	}
	t.rootDir = rootDir

	// Walk and collect all non-nullspace directories BEFORE attaching any inotify watches
	// so the host tracker's own WalkDir opens never emit IN_OPEN / IN_ACCESS events.
	type dirItem struct {
		full string
		rel  string
	}
	dirs := []dirItem{{full: rootDir, rel: ""}}
	walkErr := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == rootDir {
			return nil
		}
		rel, err := filepath.Rel(rootDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if tree.IsNullspacePath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, dirItem{full: path, rel: rel})
		}
		return nil
	})
	if walkErr != nil {
		return t
	}

	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return t
	}
	t.fd = fd
	t.wdToRel = make(map[int32]string, len(dirs))
	t.relToWD = make(map[string]int32, len(dirs))
	t.reads = make(map[string]struct{})
	t.buf = make([]byte, 64*1024)
	t.known = true

	for _, d := range dirs {
		if err := t.addWatch(d.full, d.rel); err != nil {
			t.closeFDs()
			t.known = false
			return t
		}
	}

	var pipeFDs [2]int
	if err := syscall.Pipe2(pipeFDs[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		t.closeFDs()
		t.known = false
		return t
	}
	t.wakeR = pipeFDs[0]
	t.wakeW = pipeFDs[1]

	epfd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		t.closeFDs()
		t.known = false
		return t
	}
	t.epfd = epfd

	if err := syscall.EpollCtl(t.epfd, syscall.EPOLL_CTL_ADD, t.fd, &syscall.EpollEvent{
		Events: syscall.EPOLLIN,
		Fd:     int32(t.fd),
	}); err != nil {
		t.closeFDs()
		t.known = false
		return t
	}
	if err := syscall.EpollCtl(t.epfd, syscall.EPOLL_CTL_ADD, t.wakeR, &syscall.EpollEvent{
		Events: syscall.EPOLLIN,
		Fd:     int32(t.wakeR),
	}); err != nil {
		t.closeFDs()
		t.known = false
		return t
	}

	t.doneCh = make(chan struct{})
	go t.loop()
	return t
}

func (t *workspaceReadTracker) addWatch(fullPath, rel string) error {
	wd, err := syscall.InotifyAddWatch(t.fd, fullPath, readTraceWatchMask)
	if err != nil {
		return err
	}
	w := int32(wd)
	if oldRel, ok := t.wdToRel[w]; ok && oldRel != rel {
		delete(t.relToWD, oldRel)
	}
	t.wdToRel[w] = rel
	t.relToWD[rel] = w
	return nil
}

func (t *workspaceReadTracker) loop() {
	defer close(t.doneCh)
	var events [4]syscall.EpollEvent
	for {
		n, err := syscall.EpollWait(t.epfd, events[:], -1)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			t.known = false
			return
		}
		stopRequested := false
		for i := 0; i < n; i++ {
			if int(events[i].Fd) == t.fd {
				t.drainAndWatch("")
			}
			if int(events[i].Fd) == t.wakeR {
				stopRequested = true
			}
		}
		if stopRequested {
			return
		}
	}
}

func (t *workspaceReadTracker) Stop() ([]string, bool) {
	if t == nil {
		return nil, false
	}
	t.stopOnce.Do(func() {
		if t.wakeW >= 0 {
			_ = syscall.Close(t.wakeW)
			t.wakeW = -1
		}
		if t.doneCh != nil {
			<-t.doneCh
		}
		if t.fd >= 0 {
			// Final non-blocking drain after Driver.Exec returns, before closing the inotify fd.
			t.drainAndWatch("")
		}
		t.closeFDs()
	})
	if !t.known {
		return nil, false
	}
	out := make([]string, 0, len(t.reads))
	for p := range t.reads {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, true
}

func (t *workspaceReadTracker) closeFDs() {
	if t.epfd >= 0 {
		_ = syscall.Close(t.epfd)
		t.epfd = -1
	}
	if t.wakeR >= 0 {
		_ = syscall.Close(t.wakeR)
		t.wakeR = -1
	}
	if t.wakeW >= 0 {
		_ = syscall.Close(t.wakeW)
		t.wakeW = -1
	}
	if t.fd >= 0 {
		_ = syscall.Close(t.fd)
		t.fd = -1
	}
}

func (t *workspaceReadTracker) drainAndWatch(suppressDir string) {
	var newDirs []string
	t.drain(suppressDir, &newDirs)
	if len(newDirs) > 0 && t.known {
		t.watchDynamicSubtrees(newDirs)
	}
}

func (t *workspaceReadTracker) drain(suppressDir string, newDirs *[]string) {
	for {
		n, err := syscall.Read(t.fd, t.buf)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
				return
			}
			t.known = false
			return
		}
		if n == 0 {
			return
		}
		t.parseEvents(t.buf[:n], suppressDir, newDirs)
	}
}

func (t *workspaceReadTracker) parseEvents(raw []byte, suppressDir string, newDirs *[]string) {
	const hdrSize = syscall.SizeofInotifyEvent
	for offset := 0; offset+hdrSize <= len(raw); {
		wd := int32(binary.NativeEndian.Uint32(raw[offset : offset+4]))
		mask := binary.NativeEndian.Uint32(raw[offset+4 : offset+8])
		nameLen := int(binary.NativeEndian.Uint32(raw[offset+12 : offset+16]))
		offset += hdrSize
		if nameLen < 0 || offset+nameLen > len(raw) {
			t.known = false
			return
		}
		nameBytes := raw[offset : offset+nameLen]
		offset += nameLen
		if idx := bytes.IndexByte(nameBytes, 0); idx >= 0 {
			nameBytes = nameBytes[:idx]
		}
		t.handleEvent(wd, mask, string(nameBytes), suppressDir, newDirs)
	}
}

func (t *workspaceReadTracker) handleEvent(wd int32, mask uint32, name, suppressDir string, newDirs *[]string) {
	if mask&syscall.IN_Q_OVERFLOW != 0 {
		t.known = false
		return
	}
	if mask&syscall.IN_IGNORED != 0 {
		if oldRel, ok := t.wdToRel[wd]; ok {
			delete(t.wdToRel, wd)
			if curWD, exists := t.relToWD[oldRel]; exists && curWD == wd {
				delete(t.relToWD, oldRel)
			}
		}
		return
	}
	if !t.known {
		return
	}
	dirRel, ok := t.wdToRel[wd]
	if !ok {
		t.known = false
		return
	}

	if mask&syscall.IN_ISDIR != 0 {
		targetRel := dirRel
		if name != "" {
			if targetRel == "" {
				targetRel = name
			} else {
				targetRel = targetRel + "/" + name
			}
		}
		targetRel = filepath.ToSlash(targetRel)
		if targetRel != "" && tree.IsNullspacePath(targetRel) {
			return
		}
		if mask&(syscall.IN_OPEN|syscall.IN_ACCESS) != 0 {
			if suppressDir != "" && targetRel == suppressDir {
				// Ignore the host tracker's own synchronous ReadDir open during dynamic watch registration.
			} else if targetRel == "" {
				t.reads["."] = struct{}{}
			} else {
				t.reads[targetRel+"/"] = struct{}{}
			}
		}
		if mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 && name != "" && newDirs != nil {
			*newDirs = append(*newDirs, targetRel)
		}
		return
	}

	if mask&(syscall.IN_OPEN|syscall.IN_ACCESS) != 0 {
		if name == "" {
			return
		}
		rel := name
		if dirRel != "" {
			rel = dirRel + "/" + name
		}
		rel = filepath.ToSlash(rel)
		if tree.IsNullspacePath(rel) {
			return
		}
		t.reads[rel] = struct{}{}
	}
}

func (t *workspaceReadTracker) watchDynamicSubtrees(initial []string) {
	queue := append([]string(nil), initial...)
	visited := make(map[string]bool, len(queue))
	for len(queue) > 0 && t.known {
		rel := queue[0]
		queue = queue[1:]
		if rel == "" || visited[rel] || tree.IsNullspacePath(rel) {
			continue
		}
		visited[rel] = true
		fullPath := filepath.Join(t.rootDir, filepath.FromSlash(rel))
		if err := t.addWatch(fullPath, rel); err != nil {
			t.known = false
			return
		}
		entries, err := os.ReadDir(fullPath)
		if err != nil {
			t.known = false
			return
		}
		// Synchronously drain self-opens generated by our own os.ReadDir(fullPath)
		// without suppressing file opens or other directories' events.
		t.drain(rel, &queue)
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			childRel := rel + "/" + ent.Name()
			if tree.IsNullspacePath(childRel) {
				continue
			}
			queue = append(queue, childRel)
		}
	}
}
