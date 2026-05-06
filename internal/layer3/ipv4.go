package layer3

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