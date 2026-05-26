package middleboxes

import (
	"fmt"
	"sync"
)

const (
	NATMinPort uint16 = 40000
	NATMaxPort uint16 = 65535
)

type NATEntry struct {
	Protocol    uint8
	PrivateIP   string
	PrivatePort uint16
	PublicIP    string
	PublicPort  uint16
}

type NATTable struct {
	PublicIP       string
	InsideIfaceID  int
	OutsideIfaceID int
	entries        []*NATEntry
	nextPort       uint16
	mu             sync.Mutex
}

func NewNATTable(publicIP string, insideID, outsideID int) *NATTable {
	return &NATTable{
		PublicIP:       publicIP,
		InsideIfaceID:  insideID,
		OutsideIfaceID: outsideID,
		nextPort:       NATMinPort,
	}
}

// LookupOrAllocate finds an existing SNAT mapping or allocates a new public port.
func (t *NATTable) LookupOrAllocate(protocol uint8, privateIP string, privatePort uint16) *NATEntry {
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, e := range t.entries {
		if e.Protocol == protocol && e.PrivateIP == privateIP && e.PrivatePort == privatePort {
			return e
		}
	}

	entry := &NATEntry{
		Protocol:    protocol,
		PrivateIP:   privateIP,
		PrivatePort: privatePort,
		PublicIP:    t.PublicIP,
		PublicPort:  t.allocatePort(),
	}
	t.entries = append(t.entries, entry)
	return entry
}

// LookupByPublicPort finds a NAT entry for inbound traffic (DNAT).
func (t *NATTable) LookupByPublicPort(protocol uint8, publicPort uint16) (*NATEntry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, e := range t.entries {
		if e.Protocol == protocol && e.PublicPort == publicPort {
			return e, true
		}
	}
	return nil, false
}

func (t *NATTable) allocatePort() uint16 {
	for {
		port := t.nextPort
		t.nextPort++
		if t.nextPort > NATMaxPort {
			t.nextPort = NATMinPort
		}
		inUse := false
		for _, e := range t.entries {
			if e.PublicPort == port {
				inUse = true
				break
			}
		}
		if !inUse {
			return port
		}
	}
}

func (t *NATTable) Entries() []*NATEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := make([]*NATEntry, len(t.entries))
	copy(cp, t.entries)
	return cp
}

func (t *NATTable) Clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries = t.entries[:0]
	t.nextPort = NATMinPort
}

func ProtocolName(p uint8) string {
	switch p {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return fmt.Sprintf("proto-%d", p)
	}
}
