//go:build !linux

package box

func canTrackReads(_ Driver) bool {
	return false
}

type workspaceReadTracker struct{}

func startWorkspaceReadTracker(_ string) *workspaceReadTracker {
	return &workspaceReadTracker{}
}

func (t *workspaceReadTracker) Stop() ([]string, bool) {
	return nil, false
}
