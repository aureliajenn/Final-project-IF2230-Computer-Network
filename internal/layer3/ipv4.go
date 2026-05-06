package layer3

import (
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


func (p *IPPacket) ToBytes() []byte


func FromBytes(data []byte) (*IPPacket, error)


func ComputeChecksum(data []byte) uint16

func ValidateChecksum(packet *IPPacket) bool

func (p *IPPacket) RecomputeChecksum()

func (p *IPPacket) HeaderLen() int

func (p *IPPacket) PayloadLen() int

func (p *IPPacket) Version() uint8

func IPToBytes(ip string) ([4]byte, error)

func bytesToIP(b [4]byte) string

func (p *IPPacket) rawHeader() []byte