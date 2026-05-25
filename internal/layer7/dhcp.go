package layer7

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	DHCPMagicCookie = 0x63825363

	DHCPOpRequest = 1
	DHCPOpReply   = 2

	DHCPHTypeEthernet = 1
	DHCPHLenEthernet  = 6

	DHCPPortServer = 67
	DHCPPortClient = 68

	// DHCP option tags
	DHCPOptionSubnetMask  = 1
	DHCPOptionRouter      = 3
	DHCPOptionDNSServer   = 6
	DHCPOptionHostName    = 12
	DHCPOptionLeaseTime   = 51
	DHCPOptionMessageType = 53
	DHCPOptionServerID    = 54
	DHCPOptionRequestedIP = 50
	DHCPOptionEnd         = 255

	// DHCP message types (for option 53)
	DHCPDiscover = 1
	DHCPOffer    = 2
	DHCPRequest  = 3
	DHCPAck      = 5
	DHCPNak      = 6
	DHCPRelease  = 7
)

// DHCP message (RFC 2131)
type DHCPPacket struct {
	Op      uint8 // 1=Request, 2=Reply
	HType   uint8 // 1=Ethernet
	HLen    uint8 // 6
	Hops    uint8
	XID     uint32 // Transaction ID
	Secs    uint16
	Flags   uint16    // 0x8000 = Broadcast flag
	CIAddr  [4]byte   // Client IP
	YIAddr  [4]byte   // Your IP
	SIAddr  [4]byte   // Server IP
	GIAddr  [4]byte   // Gateway/Relay IP
	CHAddr  [16]byte  // Client hardware address (MAC)
	SName   [64]byte  // Server hostname
	File    [128]byte // Boot file name
	Options []DHCPOption
}

type DHCPOption struct {
	Tag   uint8
	Value []byte
}

func NewDHCPPacket() *DHCPPacket {
	return &DHCPPacket{
		HType: DHCPHTypeEthernet,
		HLen:  DHCPHLenEthernet,
	}
}

func (p *DHCPPacket) GetOption(tag uint8) []byte {
	for _, opt := range p.Options {
		if opt.Tag == tag {
			return opt.Value
		}
	}
	return nil
}

func (p *DHCPPacket) MessageType() uint8 {
	v := p.GetOption(DHCPOptionMessageType)
	if len(v) == 0 {
		return 0
	}
	return v[0]
}

func IP4ToBytes(ip string) [4]byte {
	var out [4]byte
	var octets [4]int
	n, _ := fmt.Sscanf(ip, "%d.%d.%d.%d", &octets[0], &octets[1], &octets[2], &octets[3])
	if n == 4 {
		for i := 0; i < 4; i++ {
			out[i] = byte(octets[i])
		}
	}
	return out
}

func BytesToIP4(b [4]byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

func (p *DHCPPacket) IP4ToBytes(ip string) [4]byte { return IP4ToBytes(ip) }

func (p *DHCPPacket) SetOption(tag uint8, value []byte) {
	for i, opt := range p.Options {
		if opt.Tag == tag {
			p.Options[i].Value = value
			return
		}
	}
	p.Options = append(p.Options, DHCPOption{Tag: tag, Value: value})
}

// serializes DHCP packet
func (p *DHCPPacket) ToBytes() []byte {
	buf := make([]byte, 240)
	buf[0] = p.Op
	buf[1] = p.HType
	buf[2] = p.HLen
	buf[3] = p.Hops
	binary.BigEndian.PutUint32(buf[4:8], p.XID)
	binary.BigEndian.PutUint16(buf[8:10], p.Secs)
	binary.BigEndian.PutUint16(buf[10:12], p.Flags)
	copy(buf[12:16], p.CIAddr[:])
	copy(buf[16:20], p.YIAddr[:])
	copy(buf[20:24], p.SIAddr[:])
	copy(buf[24:28], p.GIAddr[:])
	copy(buf[28:44], p.CHAddr[:])
	copy(buf[44:108], p.SName[:])
	copy(buf[108:236], p.File[:])
	binary.BigEndian.PutUint32(buf[236:240], DHCPMagicCookie)

	for _, opt := range p.Options {
		if opt.Tag == DHCPOptionEnd {
			buf = append(buf, DHCPOptionEnd)
			continue
		}
		buf = append(buf, opt.Tag)
		buf = append(buf, byte(len(opt.Value)))
		buf = append(buf, opt.Value...)
	}
	if len(p.Options) == 0 || p.Options[len(p.Options)-1].Tag != DHCPOptionEnd {
		buf = append(buf, DHCPOptionEnd)
	}
	return buf
}

// deserializes raw bytes into DHCPPacket
func DHCPPacketFromBytes(data []byte) (*DHCPPacket, error) {
	if len(data) < 240+4 {
		return nil, fmt.Errorf("DHCP packet too short: %d bytes", len(data))
	}

	p := &DHCPPacket{
		Op:    data[0],
		HType: data[1],
		HLen:  data[2],
		Hops:  data[3],
		XID:   binary.BigEndian.Uint32(data[4:8]),
		Secs:  binary.BigEndian.Uint16(data[8:10]),
		Flags: binary.BigEndian.Uint16(data[10:12]),
	}
	copy(p.CIAddr[:], data[12:16])
	copy(p.YIAddr[:], data[16:20])
	copy(p.SIAddr[:], data[20:24])
	copy(p.GIAddr[:], data[24:28])
	copy(p.CHAddr[:], data[28:44])
	copy(p.SName[:], data[44:108])
	copy(p.File[:], data[108:236])

	pos := 240
	for pos < len(data) {
		tag := data[pos]
		if tag == DHCPOptionEnd {
			break
		}
		pos++
		if pos >= len(data) {
			break
		}
		length := int(data[pos])
		pos++
		if pos+length > len(data) {
			break
		}
		value := append([]byte(nil), data[pos:pos+length]...)
		p.Options = append(p.Options, DHCPOption{Tag: tag, Value: value})
		pos += length
	}
	return p, nil
}

func parseMACBytes(mac string) [16]byte {
	var out [16]byte
	parts := strings.Split(mac, ":")
	for i, p := range parts {
		if i >= 6 {
			break
		}
		var b byte
		fmt.Sscanf(p, "%02x", &b)
		out[i] = b
	}
	return out
}

func ipToUint32(ipStr string) (uint32, bool) {
	parts := strings.Split(ipStr, ".")
	if len(parts) != 4 {
		return 0, false
	}
	var out uint32
	for _, p := range parts {
		var b byte
		n, _ := fmt.Sscanf(p, "%d", &b)
		if n != 1 {
			return 0, false
		}
		out = (out << 8) | uint32(b)
	}
	return out, true
}

func uint32ToIP(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
