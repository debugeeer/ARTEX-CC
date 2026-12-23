package api

import (
	"os"
	"os/exec"
)

func setProcessGroup(*exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) error {
	return cmd.Process.Kill()
}

// Windows has no SIGINT for child processes, so stopping a run kills it.
func interruptProcessGroup(cmd *exec.Cmd) error {
	return cmd.Process.Kill()
}

func fileOwner(os.FileInfo) (int, bool) {
	return 0, false
}

// keepModeAndOwner flushes f to disk: on Windows it inherits its access from
// the directory, as old did.
func keepModeAndOwner(f *os.File, _ os.FileInfo) error {
	return f.Sync()
}
