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

		// handle fragment reassembly for TCP packets
		if IsFragment(ipPacket) {
			rt := hostReassemblyTables[host]
			if rt != nil {
				reassembled, complete := rt.ProcessFragment(host.Name, ipPacket)
				if !complete {
					return // wait for more fragments
				}
				ipPacket = reassembled
			}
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
			prevHandler(host, ipPacket.ToBytes())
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

func ListenTCP(h *core.Host, port uint16) (*layer4.TCPSocket, error) {
	localIP := strings.Split(h.IPAddress, "/")[0]
	if localIP == "" {
		return nil, fmt.Errorf("host %s has no IP address", h.Name)
	}

	if existing, ok := h.TCPSockets[port]; ok {
		return existing, nil
	}

	var sock *layer4.TCPSocket
	sock = layer4.NewTCPSocket(localIP, port, func(segment *layer4.TCPSegment) error {
		if sock.RemoteIP == "" {
			return fmt.Errorf("TCP listener %s:%d has no remote IP", localIP, port)
		}
		return SendTCPPacket(h, sock.RemoteIP, segment.SourcePort, segment.DestinationPort, segment)
	})

	if err := sock.Listen(); err != nil {
		return nil, err
	}

	h.TCPSockets[port] = sock
	fmt.Printf("[TCP] Host %s listening on %s:%d\n", h.Name, localIP, port)
	return sock, nil
}

func TCPConnect(client *core.Host, remoteIP string, remotePort uint16) (*layer4.TCPSocket, error) {
	localIP := strings.Split(client.IPAddress, "/")[0]
	if localIP == "" {
		return nil, fmt.Errorf("host %s has no IP address", client.Name)
	}

	localPort := client.AllocatePort()

	var sock *layer4.TCPSocket
	sock = layer4.NewTCPSocket(localIP, localPort, func(segment *layer4.TCPSegment) error {
		return SendTCPPacket(client, remoteIP, segment.SourcePort, segment.DestinationPort, segment)
	})

	client.TCPSockets[localPort] = sock

	fmt.Printf("[TCP] Host %s connecting from %s:%d to %s:%d\n",
		client.Name, localIP, localPort, remoteIP, remotePort)

	if err := sock.ActiveOpen(remoteIP, remotePort); err != nil {
		delete(client.TCPSockets, localPort)
		return nil, err
	}

	if sock.State != layer4.TCPStateEstablished {
		return sock, fmt.Errorf("TCP handshake did not reach ESTABLISHED (state=%s)", sock.State)
	}

	fmt.Printf("[TCP] Connection established: %s:%d -> %s:%d\n",
		localIP, localPort, remoteIP, remotePort)
	return sock, nil
}
