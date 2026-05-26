package layer3

import (
	"fmt"

	"magi-system/internal/layer4"
	"magi-system/internal/middleboxes"
)

// ApplySNAT rewrites the source IP and port of an outbound packet (inside → outside).
// The IP packet's source address and the L4 segment's source port are updated,
// and both checksums (IPv4 header + L4 pseudo-header) are recomputed.
// Returns true if NAT was applied.
func ApplySNAT(natTable *middleboxes.NATTable, packet *IPPacket) bool {
	if natTable == nil || packet == nil {
		return false
	}
	if packet.Protocol != ProtocolTCP && packet.Protocol != ProtocolUDP {
		return false
	}

	srcPort, err := extractSrcPort(packet)
	if err != nil {
		return false
	}

	entry := natTable.LookupOrAllocate(packet.Protocol, packet.SourceIP, srcPort)

	oldSrcIP := packet.SourceIP
	oldSrcPort := srcPort

	packet.SourceIP = entry.PublicIP
	packet.RecomputeChecksum()

	if err := rewriteSrcPort(packet, entry.PublicPort); err != nil {
		packet.SourceIP = oldSrcIP
		packet.RecomputeChecksum()
		return false
	}

	fmt.Printf("[NAT] SNAT: %s:%d → %s:%d (%s)\n",
		oldSrcIP, oldSrcPort, entry.PublicIP, entry.PublicPort,
		middleboxes.ProtocolName(packet.Protocol))
	return true
}

// ApplyDNAT rewrites the destination IP and port of an inbound packet (outside → inside).
// Requires an existing NAT mapping created by SNAT.
// Returns true if NAT was applied.
func ApplyDNAT(natTable *middleboxes.NATTable, packet *IPPacket) bool {
	if natTable == nil || packet == nil {
		return false
	}
	if packet.Protocol != ProtocolTCP && packet.Protocol != ProtocolUDP {
		return false
	}

	dstPort, err := extractDstPort(packet)
	if err != nil {
		return false
	}

	entry, ok := natTable.LookupByPublicPort(packet.Protocol, dstPort)
	if !ok {
		return false
	}

	oldDstIP := packet.DestIP
	oldDstPort := dstPort

	packet.DestIP = entry.PrivateIP
	packet.RecomputeChecksum()

	if err := rewriteDstPort(packet, entry.PrivatePort); err != nil {
		packet.DestIP = oldDstIP
		packet.RecomputeChecksum()
		return false
	}

	fmt.Printf("[NAT] DNAT: %s:%d → %s:%d (%s)\n",
		oldDstIP, oldDstPort, entry.PrivateIP, entry.PrivatePort,
		middleboxes.ProtocolName(packet.Protocol))
	return true
}

// extractSrcPort reads the source port from the L4 payload without modifying it.
func extractSrcPort(packet *IPPacket) (uint16, error) {
	switch packet.Protocol {
	case ProtocolTCP:
		seg := &layer4.TCPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return 0, err
		}
		return seg.SourcePort, nil
	case ProtocolUDP:
		seg := &layer4.UDPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return 0, err
		}
		return seg.SourcePort, nil
	}
	return 0, fmt.Errorf("unsupported protocol %d", packet.Protocol)
}

// extractDstPort reads the destination port from the L4 payload without modifying it.
func extractDstPort(packet *IPPacket) (uint16, error) {
	switch packet.Protocol {
	case ProtocolTCP:
		seg := &layer4.TCPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return 0, err
		}
		return seg.DestinationPort, nil
	case ProtocolUDP:
		seg := &layer4.UDPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return 0, err
		}
		return seg.DestinationPort, nil
	}
	return 0, fmt.Errorf("unsupported protocol %d", packet.Protocol)
}

// rewriteSrcPort replaces the L4 source port and recomputes the L4 checksum.
// Must be called after packet.SourceIP is already updated.
func rewriteSrcPort(packet *IPPacket, newPort uint16) error {
	switch packet.Protocol {
	case ProtocolTCP:
		seg := &layer4.TCPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return err
		}
		seg.SourcePort = newPort
		cs, err := seg.CalculateChecksum(packet.SourceIP, packet.DestIP)
		if err != nil {
			return err
		}
		seg.Checksum = cs
		packet.Payload = seg.ToBytes()
	case ProtocolUDP:
		seg := &layer4.UDPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return err
		}
		seg.SourcePort = newPort
		cs, err := seg.CalculateChecksum(packet.SourceIP, packet.DestIP)
		if err != nil {
			return err
		}
		seg.Checksum = cs
		packet.Payload = seg.ToBytes()
	}
	return nil
}

// rewriteDstPort replaces the L4 destination port and recomputes the L4 checksum.
// Must be called after packet.DestIP is already updated.
func rewriteDstPort(packet *IPPacket, newPort uint16) error {
	switch packet.Protocol {
	case ProtocolTCP:
		seg := &layer4.TCPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return err
		}
		seg.DestinationPort = newPort
		cs, err := seg.CalculateChecksum(packet.SourceIP, packet.DestIP)
		if err != nil {
			return err
		}
		seg.Checksum = cs
		packet.Payload = seg.ToBytes()
	case ProtocolUDP:
		seg := &layer4.UDPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return err
		}
		seg.DestinationPort = newPort
		cs, err := seg.CalculateChecksum(packet.SourceIP, packet.DestIP)
		if err != nil {
			return err
		}
		seg.Checksum = cs
		packet.Payload = seg.ToBytes()
	}
	return nil
}
