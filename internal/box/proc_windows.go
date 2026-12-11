//go:build windows

package box

import (
	"os/exec"
	"time"
)

func configureProcGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 100 * time.Millisecond
}
