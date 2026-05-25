package layer3

import (
	"encoding/binary"
	"fmt"
	"net"
)


const (
	ProtocolICMP uint8 = 1
	ProtocolTCP uint8 = 6
	ProtocolUDP uint8 = 17
)

const IPv4HeaderLen = 20
const DefaultTTL uint8 = 64

type IPPacket struct {
	VersionIHL uint8 
	TOS uint8
	TotalLen uint16
	TTL uint8
	Protocol uint8
	Checksum uint16
	SourceIP string
	DestIP string
	Payload []byte // can be nil for header-only packets
}


func NewIPPacket(srcIP, dstIP string, protocol uint8, ttl uint8, payload []byte) (*IPPacket, error) {
	if net.ParseIP(srcIP).To4() == nil {
		return nil, fmt.Errorf("invalid source IPv4 address: %q", srcIP)
	}
	if net.ParseIP(dstIP).To4() == nil {
		return nil, fmt.Errorf("invalid destination IPv4 address: %q", dstIP)
	}

	p := &IPPacket{
		VersionIHL: 0x45,
		TOS: 0,
		TotalLen: uint16(IPv4HeaderLen + len(payload)),
		TTL: ttl,
		Protocol: protocol,
		Checksum: 0,
		SourceIP: srcIP,
		DestIP: dstIP,
		Payload: append([]byte(nil), payload...),
	}

	p.Checksum = ComputeChecksum(p.rawHeader())
	return p, nil
}


func (p *IPPacket) ToBytes() []byte {
	hdr := p.rawHeader()
	binary.BigEndian.PutUint16(hdr[10:12], p.Checksum)

	out := make([]byte, len(hdr)+len(p.Payload))
	copy(out, hdr)
	copy(out[len(hdr):], p.Payload)
	return out
}

func (p *IPPacket) rawHeader() []byte {
	hdr := make([]byte, IPv4HeaderLen)

	src, _ := IPToBytes(p.SourceIP)
	dst, _ := IPToBytes(p.DestIP)

	hdr[0] = p.VersionIHL
	hdr[1] = p.TOS
	binary.BigEndian.PutUint16(hdr[2:4], p.TotalLen)
	hdr[8] = p.TTL
	hdr[9] = p.Protocol
	copy(hdr[12:16], src[:])
	copy(hdr[16:20], dst[:])

	return hdr
}

func FromBytes(data []byte) (*IPPacket, error) {
	if len(data) < IPv4HeaderLen {
		return nil, fmt.Errorf("packet too short. need %d bytes, got %d", IPv4HeaderLen, len(data))
	}

	vIHL := data[0]
	ihl := int(vIHL&0x0F) * 4
	if ihl < IPv4HeaderLen {
		return nil, fmt.Errorf("IHL field %d is invalid (minimum is 5 → 20 bytes)", vIHL&0x0F)
	}
	if len(data) < ihl {
		return nil, fmt.Errorf("data length %d is shorter than IHL %d", len(data), ihl)
	}

	totalLen := binary.BigEndian.Uint16(data[2:4])
	if int(totalLen) < ihl {
		return nil, fmt.Errorf("TotalLen %d < IHL %d — malformed packet", totalLen, ihl)
	}

	payloadEnd := int(totalLen)
	if payloadEnd > len(data) {
		payloadEnd = len(data)
	}
	payload := make([]byte, payloadEnd-ihl)
	copy(payload, data[ihl:payloadEnd])

	p := &IPPacket{
		VersionIHL: vIHL,
		TOS: data[1],
		TotalLen: totalLen,
		TTL: data[8],
		Protocol: data[9],
		Checksum: binary.BigEndian.Uint16(data[10:12]),
		SourceIP: bytesToIP([4]byte{data[12], data[13], data[14], data[15]}),
		DestIP: bytesToIP([4]byte{data[16], data[17], data[18], data[19]}),
		Payload: payload,
	}
	return p, nil
}
func ComputeChecksum(data []byte) uint16 {
	var sum uint32

	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}

	if len(data)%2 != 0 {
		sum += uint32(data[len(data)-1]) << 8
	}

	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}

	return ^uint16(sum)
}

func ValidateChecksum(packet *IPPacket) bool {
	hdr := packet.rawHeader()
	binary.BigEndian.PutUint16(hdr[10:12], packet.Checksum)
	return ComputeChecksum(hdr) == 0
}

func (p *IPPacket) RecomputeChecksum() {
	p.Checksum = 0
	p.Checksum = ComputeChecksum(p.rawHeader())
}

func (p *IPPacket) HeaderLen() int {
	return int(p.VersionIHL&0x0F) * 4
}

func (p *IPPacket) PayloadLen() int {
	hlen := p.HeaderLen()
	total := int(p.TotalLen)
	if total <= hlen {
		return 0
	}
	return total - hlen
}

func (p *IPPacket) Version() uint8 {
	return p.VersionIHL >> 4
}


func IPToBytes(ip string) ([4]byte, error) {
	var out [4]byte
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return out, fmt.Errorf("invalid IP address: %q", ip)
	}
	v4 := parsed.To4()
	if v4 == nil {
		return out, fmt.Errorf("not an IPv4 address: %q", ip)
	}
	copy(out[:], v4)
	return out, nil
}


func bytesToIP(b [4]byte) string {
	return net.IP(b[:]).String()
}
