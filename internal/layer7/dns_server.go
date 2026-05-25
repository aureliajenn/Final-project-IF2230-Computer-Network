package layer7

import (
	"fmt"
	"strings"
	"sync"

	"magi-system/internal/core"
)

type DNSRecord struct {
	Name  string
	Type  uint16
	Value string
	TTL   uint32
}

type DNSServer struct {
	host    *core.Host
	sock    *MagiSocket
	records []DNSRecord
	mu      sync.RWMutex
	running bool
}

func NewDNSServer(host *core.Host) (*DNSServer, error) {
	sock, err := NewMagiSocket(host, AF_INET, SOCK_DGRAM)
	if err != nil {
		return nil, fmt.Errorf("create socket: %w", err)
	}
	return &DNSServer{
		host:    host,
		sock:    sock,
		records: make([]DNSRecord, 0),
	}, nil
}

func (s *DNSServer) cleanHostIP() string {
	return strings.Split(s.host.IPAddress, "/")[0]
}

// AddRecord adds a DNS A record
func (s *DNSServer) AddRecord(name, ip string, ttl uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.records {
		if strings.EqualFold(r.Name, name) && r.Type == DNSTypeA {
			s.records = append(s.records[:i], s.records[i+1:]...)
			break
		}
	}
	s.records = append(s.records, DNSRecord{
		Name:  strings.ToLower(strings.TrimSuffix(name, ".")),
		Type:  DNSTypeA,
		Value: ip,
		TTL:   ttl,
	})
}

// Start begins listening for DNS queries on port 53 using MagiSocket.
// The MagiSocket's custom UDP handler processes queries inline.
func (s *DNSServer) Start() error {
	if s.running {
		return fmt.Errorf("DNS server already running on %s", s.host.Name)
	}

	// Bind to port 53 via MagiSocket, then set a custom handler
	if err := s.sock.Bind("0.0.0.0", DNSPort); err != nil {
		return fmt.Errorf("bind port 53: %w", err)
	}

	s.sock.SetUDPHandler(func(payload []byte, srcIP string, srcPort uint16) {
		query, err := DNSMessageFromBytes(payload)
		if err != nil {
			fmt.Printf("[DNS-Server] %s: Failed to parse DNS query: %v\n", s.host.Name, err)
			return
		}

		if query.IsResponse() {
			return
		}

		fmt.Printf("[DNS-Server] %s: Received query from %s:%d", s.host.Name, srcIP, srcPort)
		for _, q := range query.Questions {
			fmt.Printf(" [%s type=%d]", q.Name, q.Type)
		}
		fmt.Println()

		resp := &DNSMessage{
			ID:    query.ID,
			Flags: query.Flags,
		}
		resp.SetResponse(DNSRCodeNoError)

		s.mu.RLock()
		defer s.mu.RUnlock()

		for _, q := range query.Questions {
			resp.Questions = append(resp.Questions, q)
			resp.QDCount++

			qName := strings.ToLower(strings.TrimSuffix(q.Name, "."))

			for _, rec := range s.records {
				recName := strings.ToLower(strings.TrimSuffix(rec.Name, "."))
				if recName == qName && rec.Type == q.Type {
					ipBytes := IP4ToBytes(rec.Value)
					resp.Answers = append(resp.Answers, DNSResourceRecord{
						Name:     q.Name,
						Type:     rec.Type,
						Class:    DNSClassIN,
						TTL:      rec.TTL,
						RDLength: 4,
						RData:    ipBytes[:],
					})
					resp.ANCount++
				}
			}
		}

		if resp.ANCount == 0 {
			resp.SetResponse(DNSRCodeNXDomain)
			fmt.Printf("[DNS-Server] %s: NXDomain for query\n", s.host.Name)
		}

		respBytes := resp.ToBytes()
		fmt.Printf("[DNS-Server] %s: Sending response (%d bytes, %d answers) to %s:%d\n",
			s.host.Name, len(respBytes), resp.ANCount, srcIP, srcPort)
		s.sock.SendTo(respBytes, srcIP, srcPort)
	})

	s.running = true
	fmt.Printf("[DNS-Server] %s: DNS server running on port 53\n", s.host.Name)
	return nil
}

// Stop stops the DNS server via MagiSocket Close
func (s *DNSServer) Stop() {
	if s.running {
		s.sock.Close()
		s.running = false
		fmt.Printf("[DNS-Server] %s: DNS server stopped\n", s.host.Name)
	}
}
