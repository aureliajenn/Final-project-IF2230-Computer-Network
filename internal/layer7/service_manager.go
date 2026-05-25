package layer7

import (
	"fmt"
	"math/rand"
	"sync"
	"time"

	"magi-system/internal/core"
)

type ServiceManager struct {
	mu sync.Mutex

	dhcpServers map[string]*DHCPServer // hostName -> server
	dnsServers  map[string]*DNSServer  // hostName -> server
	dnsRecords  map[string][]DNSRecord // hostName -> persisted records

	dhcpAssignedDNS map[string]string
}

func NewServiceManager() *ServiceManager {
	return &ServiceManager{
		dhcpServers:     make(map[string]*DHCPServer),
		dnsServers:      make(map[string]*DNSServer),
		dnsRecords:      make(map[string][]DNSRecord),
		dhcpAssignedDNS: make(map[string]string),
	}
}

func (m *ServiceManager) StartDHCPServer(host *core.Host, poolStart, poolEnd, gateway, dnsServer string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.dhcpServers[host.Name]; exists {
		return fmt.Errorf("DHCP server already running on '%s'", host.Name)
	}

	pool := NewDHCPPool(poolStart+"/24", poolStart, poolEnd)
	pool.Gateway = gateway
	pool.DNSServer = dnsServer
	pool.LeaseTimeSec = 86400

	srv, err := NewDHCPServer(host, pool)
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}
	m.dhcpServers[host.Name] = srv
	return nil
}

func (m *ServiceManager) StopDHCPServer(host *core.Host) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	srv, exists := m.dhcpServers[host.Name]
	if !exists {
		return fmt.Errorf("no DHCP server running on '%s'", host.Name)
	}
	srv.Stop()
	delete(m.dhcpServers, host.Name)
	return nil
}

func (m *ServiceManager) StartDNSServer(host *core.Host) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.dnsServers[host.Name]; exists {
		return fmt.Errorf("DNS server already running on '%s'", host.Name)
	}

	srv, err := NewDNSServer(host)
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}
	m.dnsServers[host.Name] = srv

	if records, ok := m.dnsRecords[host.Name]; ok {
		for _, rec := range records {
			srv.AddRecord(rec.Name, rec.Value, rec.TTL)
		}
	}
	return nil
}

func (m *ServiceManager) StopDNSServer(host *core.Host) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	srv, exists := m.dnsServers[host.Name]
	if !exists {
		return fmt.Errorf("no DNS server running on '%s'", host.Name)
	}
	srv.Stop()
	delete(m.dnsServers, host.Name)
	return nil
}

func (m *ServiceManager) AddDNSRecord(host *core.Host, domain, ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.dnsRecords[host.Name] = append(m.dnsRecords[host.Name], DNSRecord{
		Name: domain, Value: ip, TTL: 300,
	})
	if srv, ok := m.dnsServers[host.Name]; ok {
		srv.AddRecord(domain, ip, 300)
	}
}

func (m *ServiceManager) ListDNSRecords(host *core.Host) []DNSRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dnsRecords[host.Name]
}

func (m *ServiceManager) DNSServerIP(hostName string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dhcpAssignedDNS[hostName]
}

func (m *ServiceManager) RunDHCPDiscover(client *core.Host, serverIP string) (string, error) {
	if serverIP == "" {
		if client.DefaultGateway != "" {
			serverIP = client.DefaultGateway
		} else {
			return "", fmt.Errorf("no DHCP server IP specified")
		}
	}

	// Create MagiSocket, bind to port 68 (DHCP client port)
	sock, err := NewMagiSocket(client, AF_INET, SOCK_DGRAM)
	if err != nil {
		return "", fmt.Errorf("create socket: %w", err)
	}
	if err := sock.Bind("0.0.0.0", DHCPPortClient); err != nil {
		return "", fmt.Errorf("bind port 68: %w", err)
	}
	defer sock.Close()

	// Get client MAC
	var clientMAC string
	if ifaces := client.Interfaces(); len(ifaces) > 0 {
		clientMAC = ifaces[0].MAC
	}
	if clientMAC == "" {
		return "", fmt.Errorf("host %s has no interface", client.Name)
	}

	tid := rand.Uint32()

	// 1. DISCOVER
	discover := &DHCPPacket{
		Op:    DHCPOpRequest,
		HType: DHCPHTypeEthernet,
		HLen:  DHCPHLenEthernet,
		XID:   tid,
		Flags: 0x8000,
	}
	macBytes := parseMACBytes(clientMAC)
	copy(discover.CHAddr[:], macBytes[:])
	discover.SetOption(DHCPOptionMessageType, []byte{DHCPDiscover})
	discover.SetOption(DHCPOptionEnd, nil)

	fmt.Printf("[DHCP] %s: Sending DHCP Discover (XID=0x%08x)...\n", client.Name, tid)
	if err := sock.SendTo(discover.ToBytes(), serverIP, DHCPPortServer); err != nil {
		return "", fmt.Errorf("DHCP Discover: %w", err)
	}

	// 2. OFFER
	offerData, _, err := sock.RecvFromTimeout(1500, 2*time.Second)
	if err != nil {
		return "", fmt.Errorf("DHCP Offer timeout")
	}
	offer, err := DHCPPacketFromBytes(offerData)
	if err != nil {
		return "", fmt.Errorf("parse DHCP Offer: %w", err)
	}
	if offer.XID != tid {
		return "", fmt.Errorf("DHCP Offer XID mismatch")
	}
	if offer.MessageType() != DHCPOffer {
		return "", fmt.Errorf("expected DHCP Offer, got type %d", offer.MessageType())
	}
	fmt.Printf("[DHCP] %s: Received DHCP Offer: %s\n", client.Name, BytesToIP4(offer.YIAddr))

	// 3. REQUEST
	request := &DHCPPacket{
		Op:    DHCPOpRequest,
		HType: DHCPHTypeEthernet,
		HLen:  DHCPHLenEthernet,
		XID:   tid,
		Flags: 0x8000,
	}
	macBytes2 := parseMACBytes(clientMAC)
	copy(request.CHAddr[:], macBytes2[:])
	request.SetOption(DHCPOptionMessageType, []byte{DHCPRequest})
	request.SetOption(DHCPOptionServerID, offer.SIAddr[:])
	request.SetOption(DHCPOptionRequestedIP, offer.YIAddr[:])
	request.SetOption(DHCPOptionEnd, nil)

	fmt.Printf("[DHCP] %s: Sending DHCP Request for %s...\n", client.Name, BytesToIP4(offer.YIAddr))
	if err := sock.SendTo(request.ToBytes(), serverIP, DHCPPortServer); err != nil {
		return "", fmt.Errorf("DHCP Request: %w", err)
	}

	// 4. ACK
	ackData, _, err := sock.RecvFromTimeout(1500, 2*time.Second)
	if err != nil {
		return "", fmt.Errorf("DHCP Ack timeout")
	}
	ack, err := DHCPPacketFromBytes(ackData)
	if err != nil {
		return "", fmt.Errorf("parse DHCP Ack: %w", err)
	}
	if ack.XID != tid {
		return "", fmt.Errorf("DHCP Ack XID mismatch")
	}
	if ack.MessageType() != DHCPAck {
		return "", fmt.Errorf("expected DHCP Ack, got type %d", ack.MessageType())
	}
	fmt.Printf("[DHCP] %s: Received DHCP Ack!\n", client.Name)

	assignedIP := BytesToIP4(ack.YIAddr)
	gateway := ""
	dnsIP := ""

	if rtr := ack.GetOption(DHCPOptionRouter); len(rtr) >= 4 {
		var gwBytes [4]byte
		copy(gwBytes[:], rtr[:4])
		gateway = BytesToIP4(gwBytes)
	}
	if dns := ack.GetOption(DHCPOptionDNSServer); len(dns) >= 4 {
		var dnsBytes [4]byte
		copy(dnsBytes[:], dns[:4])
		dnsIP = BytesToIP4(dnsBytes)
	}

	fmt.Printf("[DHCP] %s: Assigned IP=%s, Gateway=%s, DNS=%s\n", client.Name, assignedIP, gateway, dnsIP)

	// Apply to host
	client.IPAddress = assignedIP + "/24"
	if gateway != "" {
		client.DefaultGateway = gateway
	}

	// Store DNS server link for later use
	if dnsIP != "" {
		m.mu.Lock()
		m.dhcpAssignedDNS[client.Name] = dnsIP
		m.mu.Unlock()
		fmt.Printf("[DHCP] %s: DNS server %s stored for automatic resolution\n", client.Name, dnsIP)
	}

	fmt.Printf("[DHCP] %s: IP configured to %s/24 via DHCP\n", client.Name, assignedIP)
	return assignedIP, nil
}

func (m *ServiceManager) ResolveDNS(host *core.Host, domain, serverIP string) (string, error) {
	if serverIP == "" {
		m.mu.Lock()
		storedIP := m.dhcpAssignedDNS[host.Name]
		m.mu.Unlock()
		if storedIP != "" {
			serverIP = storedIP
			fmt.Printf("[DNS] %s: Using DHCP-assigned DNS server %s\n", host.Name, serverIP)
		} else {
			return "", fmt.Errorf("no DNS server IP specified and no DHCP-assigned DNS server available")
		}
	}

	// Create MagiSocket, bind to port 53 (DNS client port)
	sock, err := NewMagiSocket(host, AF_INET, SOCK_DGRAM)
	if err != nil {
		return "", fmt.Errorf("create socket: %w", err)
	}
	if err := sock.Bind("0.0.0.0", DNSPort); err != nil {
		return "", fmt.Errorf("bind port 53: %w", err)
	}
	defer sock.Close()

	tid := uint16(0x1234)
	query := NewDNSQuery(tid, domain, DNSTypeA)
	queryBytes := query.ToBytes()

	fmt.Printf("[DNS] %s: Resolving %s via %s:53...\n", host.Name, domain, serverIP)
	if err := sock.SendTo(queryBytes, serverIP, DNSPort); err != nil {
		return "", fmt.Errorf("DNS query send: %w", err)
	}

	raw, _, err := sock.RecvFromTimeout(1500, 3*time.Second)
	if err != nil {
		return "", fmt.Errorf("DNS query timeout")
	}

	resp, err := DNSMessageFromBytes(raw)
	if err != nil {
		return "", fmt.Errorf("DNS response parse: %w", err)
	}
	if resp.ID != tid {
		return "", fmt.Errorf("DNS response ID mismatch: got %d, want %d", resp.ID, tid)
	}
	if resp.RCode() != DNSRCodeNoError {
		return "", fmt.Errorf("DNS error: %s", dnsRCodeString(resp.RCode()))
	}
	for _, ans := range resp.Answers {
		if ans.Type == DNSTypeA && len(ans.RData) >= 4 {
			ip := fmt.Sprintf("%d.%d.%d.%d", ans.RData[0], ans.RData[1], ans.RData[2], ans.RData[3])
			fmt.Printf("[DNS] %s: %s -> %s\n", host.Name, domain, ip)
			return ip, nil
		}
	}
	return "", fmt.Errorf("no A record for %s", domain)
}

func dnsRCodeString(code uint8) string {
	switch code {
	case 0:
		return "No Error"
	case 1:
		return "Format Error"
	case 2:
		return "Server Failure"
	case 3:
		return "NXDomain (not found)"
	default:
		return fmt.Sprintf("RCode %d", code)
	}
}
