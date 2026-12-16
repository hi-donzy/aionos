//go:build linux

package box

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	envContainerInit = "_BOLE_CONTAINER_INIT"
	envContainerCfg  = "_BOLE_CONTAINER_CFG"
)

type containerInitConfig struct {
	RootFS   string   `json:"rootfs"`
	WorkDir  string   `json:"workdir"`
	StageDir string   `json:"stagedir"`
	Command  string   `json:"command"`
	Env      []string `json:"env"`
	HostRoot bool     `json:"host_root"`
}

func init() {
	if os.Getenv(envContainerInit) == "1" {
		if err := runContainerInit(); err != nil {
			fmt.Fprintf(os.Stderr, "bole-container-init: %v\n", err)
			os.Exit(125)
		}
		os.Exit(0)
	}
}

func execIsolatedContainer(ctx context.Context, d *ContainerDriver, spec Spec, command string, out io.Writer) error {
	if d.RootFSPath == "" {
		return ErrUnisolatedFS
	}
	if _, err := os.Stat(filepath.Join(d.RootFSPath, "bin", "sh")); err != nil {
		return fmt.Errorf("%w: invalid container rootfs %q (missing bin/sh)", ErrUnisolatedFS, d.RootFSPath)
	}
	absRootFS, err := filepath.Abs(d.RootFSPath)
	if err != nil {
		return err
	}
	absWorkDir, err := filepath.Abs(spec.WorkDir)
	if err != nil {
		return err
	}
	stageDir, err := os.MkdirTemp("", "bole-ctr-*")
	if err != nil {
		return fmt.Errorf("create container stage dir: %w", err)
	}
	defer os.RemoveAll(stageDir)
	for _, sub := range []string{"upper", "work", "merged"} {
		if err := os.MkdirAll(filepath.Join(stageDir, sub), 0o700); err != nil {
			return err
		}
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for container init: %w", err)
	}
	isRoot := os.Geteuid() == 0
	cfgBytes, err := json.Marshal(containerInitConfig{
		RootFS:   absRootFS,
		WorkDir:  absWorkDir,
		StageDir: stageDir,
		Command:  command,
		Env:      PhantomEnvForBox(spec.GateURL, spec.GateToken, spec.ExtraEnv),
		HostRoot: isRoot,
	})
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, exe)
	cmd.Env = []string{
		envContainerInit + "=1",
		envContainerCfg + "=" + string(cfgBytes),
	}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = 100 * time.Millisecond

	cloneFlags := uintptr(syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC)
	attr := &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
		Setpgid:    true,
	}
	if !isRoot {
		attr.Cloneflags |= syscall.CLONE_NEWUSER
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}}
		attr.GidMappingsEnableSetgroups = false
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start isolated container: %w", err)
	}

	var cgDir string
	if isRoot {
		cgDir = attachCgroupV2(spec.ID, cmd.Process.Pid, d.MemoryBytes, d.MaxPIDs)
	}
	waitErr := cmd.Wait()
	if cgDir != "" {
		cleanupCgroupV2(cgDir)
	}
	return waitErr
}

func runContainerInit() error {
	raw := os.Getenv(envContainerCfg)
	if raw == "" {
		return errors.New("missing container init config")
	}
	var cfg containerInitConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return fmt.Errorf("decode container init config: %w", err)
	}

	// 1. Prevent mount propagation back to host (mandatory under systemd MS_SHARED root).
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make root rprivate: %w", err)
	}
	_ = syscall.Sethostname([]byte("bole-box"))

	newRoot := filepath.Join(cfg.StageDir, "merged")
	usedOverlay := false
	if cfg.HostRoot {
		opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
			cfg.RootFS, filepath.Join(cfg.StageDir, "upper"), filepath.Join(cfg.StageDir, "work"))
		if err := syscall.Mount("overlay", newRoot, "overlay", 0, opts); err == nil {
			usedOverlay = true
		}
	}
	if !usedOverlay {
		// Unprivileged rootless fallback: tmpfs root with read-only bind-mounted system entries from RootFS.
		if err := syscall.Mount("tmpfs", newRoot, "tmpfs", 0, "size=64m"); err != nil {
			return fmt.Errorf("mount tmpfs newRoot: %w", err)
		}
		entries, err := os.ReadDir(cfg.RootFS)
		if err != nil {
			return fmt.Errorf("read rootfs %s: %w", cfg.RootFS, err)
		}
		for _, ent := range entries {
			name := ent.Name()
			switch name {
			case "proc", "sys", "dev", "tmp", "workspace", ".old_root":
				continue
			}
			src := filepath.Join(cfg.RootFS, name)
			dst := filepath.Join(newRoot, name)
			info, lErr := os.Lstat(src)
			if lErr != nil {
				return lErr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, rErr := os.Readlink(src)
				if rErr != nil {
					return rErr
				}
				if err := os.Symlink(target, dst); err != nil {
					return err
				}
				continue
			}
			if info.IsDir() {
				if err := os.MkdirAll(dst, 0o755); err != nil {
					return err
				}
			} else {
				f, cErr := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o644)
				if cErr != nil {
					return cErr
				}
				_ = f.Close()
			}
			if err := syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
				return fmt.Errorf("bind %s: %w", name, err)
			}
			// Best-effort read-only remount (host rootfs remains protected).
			_ = syscall.Mount("", dst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, "")
		}
	}

	// 2. Mount ONLY the approved branch workspace, minimal /dev devices, and fresh ephemeral /tmp.
	for _, sub := range []string{"workspace", "proc", "tmp", "dev", ".old_root"} {
		if err := os.MkdirAll(filepath.Join(newRoot, sub), 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", sub, err)
		}
	}
	if err := syscall.Mount(cfg.WorkDir, filepath.Join(newRoot, "workspace"), "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind workspace: %w", err)
	}
	if err := syscall.Mount("tmpfs", filepath.Join(newRoot, "tmp"), "tmpfs", 0, "size=64m"); err != nil {
		return fmt.Errorf("mount /tmp: %w", err)
	}
	if err := syscall.Mount("tmpfs", filepath.Join(newRoot, "dev"), "tmpfs", 0, "size=4m,mode=755"); err != nil {
		return fmt.Errorf("mount /dev: %w", err)
	}
	for _, devName := range []string{"null", "zero", "urandom", "random"} {
		dst := filepath.Join(newRoot, "dev", devName)
		if f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o666); err == nil {
			_ = f.Close()
			_ = syscall.Mount("/dev/"+devName, dst, "", syscall.MS_BIND, "")
		}
	}

	// 3. Pivot root & completely detach the host filesystem tree (Axiom 3 / Theorem A: zero host '/' access).
	oldRoot := filepath.Join(newRoot, ".old_root")
	if err := syscall.PivotRoot(newRoot, oldRoot); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Chdir("/workspace"); err != nil {
		return fmt.Errorf("chdir /workspace: %w", err)
	}
	if err := syscall.Unmount("/.old_root", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("umount /.old_root: %w", err)
	}
	_ = os.Remove("/.old_root")

	// 4. Mount isolated /proc inside the new PID namespace.
	// In unprivileged userns on hosts with overmounted host /proc subpaths, Linux returns EPERM;
	// leaving /proc empty in non-root mode leaks zero host PIDs, while root mode requires fresh /proc.
	if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV, ""); err != nil {
		if cfg.HostRoot {
			return fmt.Errorf("mount /proc: %w", err)
		}
	}

	// 5. Exec command with strictly scrubbed phantom-only environment variables.
	return syscall.Exec("/bin/sh", []string{"sh", "-c", cfg.Command}, cfg.Env)
}

func attachCgroupV2(boxID string, pid int, memBytes int64, maxPIDs int) string {
	const cgRoot = "/sys/fs/cgroup"
	if _, err := os.Stat(filepath.Join(cgRoot, "cgroup.controllers")); err != nil {
		return ""
	}
	dir := filepath.Join(cgRoot, fmt.Sprintf("bole-ctr-%s-%d", sanitizeCgroupName(boxID), time.Now().UnixNano()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return ""
	}
	if memBytes <= 0 {
		memBytes = 256 << 20 // 256 MiB default cap
	}
	if maxPIDs <= 0 {
		maxPIDs = 64
	}
	_ = os.WriteFile(filepath.Join(dir, "memory.max"), []byte(strconv.FormatInt(memBytes, 10)), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pids.max"), []byte(strconv.Itoa(maxPIDs)), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644)
	return dir
}

func cleanupCgroupV2(dir string) {
	_ = os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0o644)
	_ = os.Remove(dir)
}

func sanitizeCgroupName(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			out = append(out, c)
		} else {
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "box"
	}
	return string(out)
}
