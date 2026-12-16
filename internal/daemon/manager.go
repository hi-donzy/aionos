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
	RingsFile  string
	GateURL    string
	GateEvents *proxy.EventRing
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

// InitV2 initializes the v2 SpineHub if nil and loads durable paired Rings when RingsFile is configured.
// Fails closed if RingsFile exists and cannot be read or validated.
func (m *Manager) InitV2() error {
	if m.V2 == nil {
		durableRoot := ""
		if m.MemoryFile != "" {
			durableRoot = filepath.Join(filepath.Dir(m.MemoryFile), "v2-spines")
		}
		m.V2 = NewSpineHub(durableRoot, m.Driver, m.KernelPath, m.RootfsPath, m.Policy, m.Approvals)
	}
	m.V2.SetPolicy(m.Policy)
	if m.GateURL != "" {
		m.V2.SetGateURL(m.GateURL)
	}
	if m.GateEvents != nil {
		m.V2.SetGateEvents(m.GateEvents)
	}
	if m.RingsFile != "" {
		return m.V2.SetRingsFile(m.RingsFile)
	}
	return nil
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
