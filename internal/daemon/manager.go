package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/pqc"
	"github.com/hi-donzy/aionos/internal/proxy"
)

// Manager holds shared daemon configuration and the 7-Module Bole SpineHub.
type Manager struct {
	KernelPath string
	RootfsPath string
	MemoryFile string
	Policy     proxy.PolicyFile
	Driver     hypervisor.Driver
	Approvals  *proxy.ApprovalBroker
	Signer     *pqc.Signer
	V2         *SpineHub
}

// NewManager creates a Bole daemon manager wired to the hypervisor driver and egress ApprovalBroker.
func NewManager(kernelPath, rootfsPath, memoryFile string) *Manager {
	if memoryFile == "" {
		memoryFile = filepath.Join(os.TempDir(), "boled-dead-ends.json")
	}
	return &Manager{
		KernelPath: kernelPath,
		RootfsPath: rootfsPath,
		MemoryFile: memoryFile,
		Driver:     &hypervisor.CloudHypervisorDriver{},
		Approvals:  proxy.NewApprovalBroker(60 * time.Second),
	}
}

// ShutdownAll cleanly stops schedulers and closes all open Spine ledgers on daemon exit.
func (m *Manager) ShutdownAll(_ context.Context) {
	if m.V2 != nil {
		m.V2.CloseAll()
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
