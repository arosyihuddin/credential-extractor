package oauth

import (
	"fmt"
	"net"
	"sync"

	"github.com/router-for-me/credential-extractor/internal/utils"
)

// PortManager manages port allocation for concurrent OAuth flows
type PortManager struct {
	mu             sync.Mutex
	allocatedPorts map[int]string // port -> provider
	defaultPorts   map[string]int // provider -> default port
	portRangeStart int
	portRangeEnd   int
}

// NewPortManager creates a new port manager
func NewPortManager() *PortManager {
	return &PortManager{
		allocatedPorts: make(map[int]string),
		defaultPorts: map[string]int{
			"cursor":      0,     // No callback server (polling)
			"iflow":       11451,
			"claude":      54545,
			"codex":       1455,
			"gemini":      8085,
			"antigravity": 8086,
			"gitlab":      17171,
		},
		portRangeStart: 10000,
		portRangeEnd:   20000,
	}
}

// AllocatePort allocates a port for the given provider
func (pm *PortManager) AllocatePort(provider string) (int, error) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	// Check if provider needs a callback server
	defaultPort, hasDefault := pm.defaultPorts[provider]
	if !hasDefault {
		return 0, fmt.Errorf("unknown provider: %s", provider)
	}

	// If provider doesn't need callback server (port 0), return 0
	if defaultPort == 0 {
		return 0, nil
	}

	// Try default port first
	if !pm.isPortAllocated(defaultPort) && pm.isPortAvailable(defaultPort) {
		pm.allocatedPorts[defaultPort] = provider
		utils.GetLogger().Debugf("Allocated default port %d for %s", defaultPort, provider)
		return defaultPort, nil
	}

	// Find available port in range
	for port := pm.portRangeStart; port < pm.portRangeEnd; port++ {
		if !pm.isPortAllocated(port) && pm.isPortAvailable(port) {
			pm.allocatedPorts[port] = provider
			utils.GetLogger().Debugf("Allocated dynamic port %d for %s", port, provider)
			return port, nil
		}
	}

	return 0, fmt.Errorf("no available ports in range %d-%d", pm.portRangeStart, pm.portRangeEnd)
}

// ReleasePort releases a previously allocated port
func (pm *PortManager) ReleasePort(port int) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if provider, ok := pm.allocatedPorts[port]; ok {
		delete(pm.allocatedPorts, port)
		utils.GetLogger().Debugf("Released port %d (was used by %s)", port, provider)
	}
}

// isPortAllocated checks if a port is already allocated (internal, no lock)
func (pm *PortManager) isPortAllocated(port int) bool {
	_, allocated := pm.allocatedPorts[port]
	return allocated
}

// isPortAvailable checks if a port is available on the system
func (pm *PortManager) isPortAvailable(port int) bool {
	listener, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		return false
	}
	listener.Close()
	return true
}

// GetDefaultPort returns the default port for a provider
func (pm *PortManager) GetDefaultPort(provider string) int {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	return pm.defaultPorts[provider]
}

// NeedsCallbackServer checks if a provider needs a callback server
func (pm *PortManager) NeedsCallbackServer(provider string) bool {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	port, ok := pm.defaultPorts[provider]
	return ok && port > 0
}

// GetAllocatedPorts returns a copy of currently allocated ports
func (pm *PortManager) GetAllocatedPorts() map[int]string {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	result := make(map[int]string, len(pm.allocatedPorts))
	for port, provider := range pm.allocatedPorts {
		result[port] = provider
	}
	return result
}

// SetPortRange sets the dynamic port allocation range
func (pm *PortManager) SetPortRange(start, end int) error {
	if start < 1024 || start > 65535 {
		return fmt.Errorf("invalid start port: %d (must be 1024-65535)", start)
	}
	if end < start || end > 65535 {
		return fmt.Errorf("invalid end port: %d (must be %d-65535)", end, start)
	}

	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.portRangeStart = start
	pm.portRangeEnd = end
	return nil
}
