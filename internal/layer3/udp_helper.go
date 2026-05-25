package layer3

import (
	"fmt"
	"strings"

	"magi-system/internal/core"
	"magi-system/internal/layer4"
)

// AttachUDPHostHooks sets up UDP handling for a host
// This should be called after AttachHostHooks to add UDP support
func AttachUDPHostHooks(h *core.Host) {
	// Store the previous handler if it exists
	prevHandler := h.OnReceiveIPv4

	h.OnReceiveIPv4 = func(host *core.Host, payload []byte) {
		ipPacket, err := FromBytes(payload)
		if err != nil {
			return
		}

		if !ValidateChecksum(ipPacket) {
			fmt.Printf("[L3: IPv4] Host %s dropped packet from %s: invalid IPv4 checksum\n", host.Name, ipPacket.SourceIP)
			return
		}

		// Handle UDP packets (Protocol = 17)
		if ipPacket.Protocol == ProtocolUDP {
			segment := &layer4.UDPSegment{}
			if err := segment.FromBytes(ipPacket.Payload); err != nil {
				fmt.Printf("[UDP] %s: Failed to parse UDP segment: %v\n", host.Name, err)
				return
			}

			// Process the UDP segment
			if err := host.ReceiveUDP(segment, ipPacket.SourceIP); err != nil {
				// Error already logged in ReceiveUDP
				return
			}
			return
		}

		// For other protocols, call the previous handler (ICMP, etc.)
		if prevHandler != nil {
			prevHandler(host, payload)
		} else {
			fmt.Printf("[L3: IPv4] Host %s received IP packet from %s (Protocol %d)\n",
				host.Name, ipPacket.SourceIP, ipPacket.Protocol)
		}
	}
}

// SendUDPPacket is a helper function to send UDP data wrapped in an IP packet
// This avoids circular import issues between core and layer3
func SendUDPPacket(h *core.Host, dstIP string, srcPort, dstPort uint16, data []byte) error {
	// Create UDP segment
	segment := layer4.NewUDPSegment(srcPort, dstPort, data)
	
	// Calculate checksum
	srcIP := strings.Split(h.IPAddress, "/")[0]
	checksum, err := segment.CalculateChecksum(srcIP, dstIP)
	if err != nil {
		return fmt.Errorf("failed to calculate UDP checksum: %w", err)
	}
	segment.Checksum = checksum

	// Serialize UDP segment
	udpBytes := segment.ToBytes()

	// Create IP packet with Protocol = 17 (UDP)
	ipPacket, err := NewIPPacket(
		srcIP,
		dstIP,
		ProtocolUDP,
		DefaultTTL,
		udpBytes,
	)
	if err != nil {
		return fmt.Errorf("failed to create IP packet: %w", err)
	}

	// Send via Layer 2
	h.SendIPPacket(dstIP, ipPacket.ToBytes())
	
	fmt.Printf("[UDP] %s:%d -> %s:%d (%d bytes)\n", 
		srcIP, srcPort, dstIP, dstPort, len(data))
	
	return nil
}

// SendUDPPacketFromHost is a convenience wrapper for Host.SendUDP
// It handles the IP wrapping properly
func SendUDPPacketFromHost(h *core.Host, dstIP string, dstPort uint16, srcPort uint16, data []byte) error {
	if srcPort == 0 {
		srcPort = h.AllocatePort()
	}
	return SendUDPPacket(h, dstIP, srcPort, dstPort, data)
}