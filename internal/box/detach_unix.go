//go:build !windows

package box

import "syscall"

func platformDetachedAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}
