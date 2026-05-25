package layer7

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	DNSPort = 53

	DNSFlagQR = 0x8000
	DNSFlagRD = 0x0100
	DNSFlagRA = 0x0080

	DNSRCodeNoError     = 0
	DNSRCodeFormatError = 1
	DNSRCodeNXDomain   = 3

	DNSTypeA    = 1
	DNSTypeNS   = 2
	DNSTypeCNAME = 5

	DNSClassIN = 1
)

type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

type DNSResourceRecord struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16
	RData    []byte
}

type DNSMessage struct {
	ID       uint16
	Flags    uint16
	QDCount  uint16
	ANCount  uint16
	NSCount  uint16
	ARCount  uint16
	Questions []DNSQuestion
	Answers   []DNSResourceRecord
}

func NewDNSQuery(id uint16, name string, qtype uint16) *DNSMessage {
	return &DNSMessage{
		ID:        id,
		Flags:     DNSFlagRD,
		QDCount:   1,
		Questions: []DNSQuestion{{Name: name, Type: qtype, Class: DNSClassIN}},
	}
}

func (m *DNSMessage) IsResponse() bool {
	return m.Flags&DNSFlagQR != 0
}

func (m *DNSMessage) RCode() uint8 {
	return uint8(m.Flags & 0x000F)
}

func (m *DNSMessage) SetResponse(rcode uint8) {
	m.Flags |= DNSFlagQR
	m.Flags |= DNSFlagRA
	m.Flags = (m.Flags & 0xFFF0) | uint16(rcode)
}

func encodeDomainName(name string) []byte {
	var buf []byte
	if name == "" || name == "." {
		buf = append(buf, 0)
		return buf
	}
	name = strings.TrimSuffix(name, ".")
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) > 63 {
			label = label[:63]
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0)
	return buf
}

func decodeDomainName(data []byte, offset int) (string, int, error) {
	var parts []string
	pos := offset
	jumped := false
	origPos := offset

	for {
		if pos >= len(data) {
			return "", 0, fmt.Errorf("DNS name: unexpected end at pos %d", pos)
		}
		length := int(data[pos])
		if length == 0 {
			pos++
			break
		}
		if length&0xC0 == 0xC0 {
			if pos+1 >= len(data) {
				return "", 0, fmt.Errorf("DNS name: compression pointer truncated")
			}
			ptr := (int(length&0x3F) << 8) | int(data[pos+1])
			if !jumped {
				origPos = pos + 2
				jumped = true
			}
			pos = ptr
			continue
		}
		pos++
		if pos+length > len(data) {
			return "", 0, fmt.Errorf("DNS name: label length %d exceeds data", length)
		}
		parts = append(parts, string(data[pos:pos+length]))
		pos += length
	}

	if !jumped {
		origPos = pos
	}
	return strings.Join(parts, "."), origPos - offset, nil
}

func (m *DNSMessage) ToBytes() []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], m.ID)
	binary.BigEndian.PutUint16(buf[2:4], m.Flags)
	binary.BigEndian.PutUint16(buf[4:6], m.QDCount)
	binary.BigEndian.PutUint16(buf[6:8], m.ANCount)
	binary.BigEndian.PutUint16(buf[8:10], m.NSCount)
	binary.BigEndian.PutUint16(buf[10:12], m.ARCount)

	for _, q := range m.Questions {
		buf = append(buf, encodeDomainName(q.Name)...)
		buf = binary.BigEndian.AppendUint16(buf, q.Type)
		buf = binary.BigEndian.AppendUint16(buf, q.Class)
	}

	for _, a := range m.Answers {
		buf = append(buf, encodeDomainName(a.Name)...)
		buf = binary.BigEndian.AppendUint16(buf, a.Type)
		buf = binary.BigEndian.AppendUint16(buf, a.Class)
		buf = binary.BigEndian.AppendUint32(buf, a.TTL)
		buf = binary.BigEndian.AppendUint16(buf, a.RDLength)
		buf = append(buf, a.RData...)
	}

	return buf
}

func DNSMessageFromBytes(data []byte) (*DNSMessage, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("DNS message too short: %d bytes", len(data))
	}

	m := &DNSMessage{
		ID:      binary.BigEndian.Uint16(data[0:2]),
		Flags:   binary.BigEndian.Uint16(data[2:4]),
		QDCount: binary.BigEndian.Uint16(data[4:6]),
		ANCount: binary.BigEndian.Uint16(data[6:8]),
		NSCount: binary.BigEndian.Uint16(data[8:10]),
		ARCount: binary.BigEndian.Uint16(data[10:12]),
	}

	pos := 12

	for i := uint16(0); i < m.QDCount; i++ {
		if pos >= len(data) {
			return nil, fmt.Errorf("DNS: unexpected end parsing question %d", i)
		}
		name, consumed, err := decodeDomainName(data, pos)
		if err != nil {
			return nil, fmt.Errorf("DNS question %d name: %w", i, err)
		}
		pos += consumed
		if pos+4 > len(data) {
			return nil, fmt.Errorf("DNS: question %d truncated", i)
		}
		qtype := binary.BigEndian.Uint16(data[pos : pos+2])
		qclass := binary.BigEndian.Uint16(data[pos+2 : pos+4])
		pos += 4
		m.Questions = append(m.Questions, DNSQuestion{
			Name: strings.ToLower(name), Type: qtype, Class: qclass,
		})
	}

	for i := uint16(0); i < m.ANCount; i++ {
		if pos >= len(data) {
			return nil, fmt.Errorf("DNS: unexpected end parsing answer %d", i)
		}
		name, consumed, err := decodeDomainName(data, pos)
		if err != nil {
			return nil, fmt.Errorf("DNS answer %d name: %w", i, err)
		}
		pos += consumed
		if pos+10 > len(data) {
			return nil, fmt.Errorf("DNS: answer %d truncated", i)
		}
		rr := DNSResourceRecord{
			Name:  strings.ToLower(name),
			Type:  binary.BigEndian.Uint16(data[pos : pos+2]),
			Class: binary.BigEndian.Uint16(data[pos+2 : pos+4]),
			TTL:   binary.BigEndian.Uint32(data[pos+4 : pos+8]),
		}
		rr.RDLength = binary.BigEndian.Uint16(data[pos+8 : pos+10])
		pos += 10
		if pos+int(rr.RDLength) > len(data) {
			return nil, fmt.Errorf("DNS: answer %d RData truncated (need %d, have %d)", i, rr.RDLength, len(data)-pos)
		}
		rr.RData = append([]byte(nil), data[pos:pos+int(rr.RDLength)]...)
		pos += int(rr.RDLength)
		m.Answers = append(m.Answers, rr)
	}

	return m, nil
}
