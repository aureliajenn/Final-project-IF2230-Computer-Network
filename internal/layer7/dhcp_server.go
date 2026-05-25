package layer7

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"magi-system/internal/core"
)

type DHCPPool struct {
	SubnetCIDR   string
	StartIP      string
	EndIP        string
	SubnetMask   string
	Gateway      string
	DNSServer    string
	LeaseTimeSec uint32

	mu          sync.Mutex
	allocated   map[string]string // client MAC -> IP
	reservedIPs map[string]bool   // IP -> allocated
}

type DHCPServer struct {
	host    *core.Host
	pool    *DHCPPool
	sock    *MagiSocket
	running bool
}

func NewDHCPPool(subnetCIDR string, startIP, endIP string) *DHCPPool {
	maskStr := cidrToMask(subnetCIDR)
	return &DHCPPool{
		SubnetCIDR:  subnetCIDR,
		StartIP:     startIP,
		EndIP:       endIP,
		SubnetMask:  maskStr,
		allocated:   make(map[string]string),
		reservedIPs: make(map[string]bool),
	}
}

func NewDHCPServer(host *core.Host, pool *DHCPPool) (*DHCPServer, error) {
	sock, err := NewMagiSocket(host, AF_INET, SOCK_DGRAM)
	if err != nil {
		return nil, fmt.Errorf("create socket: %w", err)
	}
	return &DHCPServer{
		host: host,
		pool: pool,
		sock: sock,
	}, nil
}

func (s *DHCPServer) cleanHostIP() string {
	return strings.Split(s.host.IPAddress, "/")[0]
}

// Allocate assigns an IP to a client MAC
func (p *DHCPPool) Allocate(clientMAC string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if ip, ok := p.allocated[clientMAC]; ok {
		return ip, nil
	}

	start, ok := ipToUint32(p.StartIP)
	if !ok {
		return "", fmt.Errorf("invalid start IP %s", p.StartIP)
	}
	end, ok := ipToUint32(p.EndIP)
	if !ok {
		return "", fmt.Errorf("invalid end IP %s", p.EndIP)
	}

	for ip := start; ip <= end; ip++ {
		ipStr := uint32ToIP(ip)
		if !p.reservedIPs[ipStr] {
			p.reservedIPs[ipStr] = true
			p.allocated[clientMAC] = ipStr
			return ipStr, nil
		}
	}

	return "", fmt.Errorf("no available IPs in pool %s - %s", p.StartIP, p.EndIP)
}

// Release frees an IP from a client
func (p *DHCPPool) Release(clientMAC string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ip, ok := p.allocated[clientMAC]; ok {
		delete(p.reservedIPs, ip)
		delete(p.allocated, clientMAC)
	}
}

// Start begins listening for DHCP requests using MagiSocket.
// The MagiSocket's custom UDP handler processes DORA inline for each incoming packet.
func (s *DHCPServer) Start() error {
	if s.running {
		return fmt.Errorf("DHCP server already running on %s", s.host.Name)
	}

	hostIP := s.cleanHostIP()
	pool := s.pool
	serverIP4 := IP4ToBytes(hostIP)

	// Bind to port 67 via MagiSocket, then set a custom handler
	if err := s.sock.Bind("0.0.0.0", DHCPPortServer); err != nil {
		return fmt.Errorf("bind port 67: %w", err)
	}

	s.sock.SetUDPHandler(func(payload []byte, srcIP string, srcPort uint16) {
		pkt, err := DHCPPacketFromBytes(payload)
		if err != nil {
			fmt.Printf("[DHCP-Server] %s: Failed to parse DHCP packet: %v\n", s.host.Name, err)
			return
		}

		clientMAC := ""
		for i := 0; i < 6; i++ {
			if i > 0 {
				clientMAC += ":"
			}
			clientMAC += fmt.Sprintf("%02x", pkt.CHAddr[i])
		}

		msgType := pkt.MessageType()
		tid := pkt.XID

		switch msgType {
		case DHCPDiscover:
			fmt.Printf("[DHCP-Server] %s: Received DISCOVER from %s (MAC=%s, XID=0x%08x)\n",
				s.host.Name, srcIP, clientMAC, tid)

			offerIP, err := pool.Allocate(clientMAC)
			if err != nil {
				fmt.Printf("[DHCP-Server] %s: No available IP for %s\n", s.host.Name, clientMAC)
				return
			}

			offerBytes := IP4ToBytes(offerIP)

			offer := &DHCPPacket{
				Op:    DHCPOpReply,
				HType: DHCPHTypeEthernet,
				HLen:  DHCPHLenEthernet,
				XID:   tid,
				Flags: 0x8000,
			}
			copy(offer.CHAddr[:], pkt.CHAddr[:])
			offer.YIAddr = offerBytes
			offer.SIAddr = serverIP4

			offer.SetOption(DHCPOptionMessageType, []byte{DHCPOffer})
			offer.SetOption(DHCPOptionServerID, serverIP4[:])

			setOpt := func(tag uint8, val string) {
				if val == "" {
					return
				}
				b := IP4ToBytes(val)
				offer.SetOption(tag, b[:])
			}
			setOpt(DHCPOptionSubnetMask, pool.SubnetMask)
			setOpt(DHCPOptionRouter, pool.Gateway)
			setOpt(DHCPOptionDNSServer, pool.DNSServer)

			if lease := pool.LeaseTimeSec; lease > 0 {
				leaseBytes := make([]byte, 4)
				leaseBytes[0] = byte(lease >> 24)
				leaseBytes[1] = byte(lease >> 16)
				leaseBytes[2] = byte(lease >> 8)
				leaseBytes[3] = byte(lease)
				offer.SetOption(DHCPOptionLeaseTime, leaseBytes)
			}
			offer.SetOption(DHCPOptionEnd, nil)

			fmt.Printf("[DHCP-Server] %s: Sending OFFER of %s to %s\n",
				s.host.Name, offerIP, clientMAC)
			s.sock.SendTo(offer.ToBytes(), srcIP, DHCPPortClient)

		case DHCPRequest:
			fmt.Printf("[DHCP-Server] %s: Received REQUEST from %s (XID=0x%08x)\n",
				s.host.Name, clientMAC, tid)

			requestedIP := pkt.GetOption(DHCPOptionRequestedIP)
			if len(requestedIP) < 4 {
				fmt.Printf("[DHCP-Server] %s: No requested IP in REQUEST\n", s.host.Name)
				return
			}
			var reqIP [4]byte
			copy(reqIP[:], requestedIP[:4])

			ack := &DHCPPacket{
				Op:    DHCPOpReply,
				HType: DHCPHTypeEthernet,
				HLen:  DHCPHLenEthernet,
				XID:   tid,
				Flags: 0x8000,
			}
			copy(ack.CHAddr[:], pkt.CHAddr[:])
			ack.YIAddr = reqIP
			ack.SIAddr = serverIP4

			ack.SetOption(DHCPOptionMessageType, []byte{DHCPAck})
			ack.SetOption(DHCPOptionServerID, serverIP4[:])

			setAckOpt := func(tag uint8, val string) {
				if val == "" {
					return
				}
				b := IP4ToBytes(val)
				ack.SetOption(tag, b[:])
			}
			setAckOpt(DHCPOptionSubnetMask, pool.SubnetMask)
			setAckOpt(DHCPOptionRouter, pool.Gateway)
			setAckOpt(DHCPOptionDNSServer, pool.DNSServer)

			ack.SetOption(DHCPOptionEnd, nil)

			fmt.Printf("[DHCP-Server] %s: Sending ACK of %s to %s\n",
				s.host.Name, BytesToIP4(reqIP), clientMAC)
			s.sock.SendTo(ack.ToBytes(), srcIP, DHCPPortClient)

		case DHCPRelease:
			fmt.Printf("[DHCP-Server] %s: Received RELEASE from %s\n", s.host.Name, clientMAC)
			pool.Release(clientMAC)

		default:
			fmt.Printf("[DHCP-Server] %s: Unknown DHCP message type %d from %s\n",
				s.host.Name, msgType, srcIP)
		}
	})

	s.running = true
	fmt.Printf("[DHCP-Server] %s: DHCP server running on port 67 (pool: %s - %s)\n",
		s.host.Name, pool.StartIP, pool.EndIP)
	return nil
}

// Stop stops the DHCP server via MagiSocket Close
func (s *DHCPServer) Stop() {
	if s.running {
		s.sock.Close()
		s.running = false
		fmt.Printf("[DHCP-Server] %s: DHCP server stopped\n", s.host.Name)
	}
}

// cidrToMask converts a CIDR notation (e.g. "192.168.1.0/24") to a dotted-decimal
// subnet mask (e.g. "255.255.255.0"). Self-implemented — no net package.
func cidrToMask(cidr string) string {
	parts := strings.Split(cidr, "/")
	if len(parts) != 2 {
		return "255.255.255.0"
	}
	prefixLen, err := strconv.Atoi(parts[1])
	if err != nil || prefixLen < 0 || prefixLen > 32 {
		return "255.255.255.0"
	}
	if prefixLen == 0 {
		return "0.0.0.0"
	}
	mask := ^uint32(0) << (32 - prefixLen)
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}
