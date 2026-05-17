package layer3

import (
	"fmt"
	"strings"

	"magi-system/internal/core"
	"magi-system/internal/layer4"
)

func AttachTCPHostHooks(h *core.Host) {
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

		if ipPacket.Protocol == ProtocolTCP {
			segment := &layer4.TCPSegment{}
			if err := segment.FromBytes(ipPacket.Payload); err != nil {
				fmt.Printf("[TCP] %s: Failed to parse TCP segment: %v\n", host.Name, err)
				return
			}

			if err := host.ReceiveTCP(segment, ipPacket.SourceIP); err != nil {
				return
			}
			return
		}

		if prevHandler != nil {
			prevHandler(host, payload)
		}
	}
}

func SendTCPPacket(h *core.Host, dstIP string, srcPort, dstPort uint16, segment *layer4.TCPSegment) error {
	srcIP := strings.Split(h.IPAddress, "/")[0]

	checksum, err := segment.CalculateChecksum(srcIP, dstIP)
	if err != nil {
		return fmt.Errorf("failed to calculate TCP checksum: %w", err)
	}
	segment.Checksum = checksum

	tcpBytes := segment.ToBytes()

	ipPacket, err := NewIPPacket(
		srcIP,
		dstIP,
		ProtocolTCP,
		DefaultTTL,
		tcpBytes,
	)
	if err != nil {
		return fmt.Errorf("failed to create IP packet: %w", err)
	}

	h.SendIPPacket(dstIP, ipPacket.ToBytes())
	return nil
}

