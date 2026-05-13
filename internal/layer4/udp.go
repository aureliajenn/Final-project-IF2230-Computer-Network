package layer4

import (
	"encoding/binary"
	"fmt"
	"errors"
)

type UDPSegment struct {
	SourcePort uint16
	DestinationPort uint16
	Length uint16 // Length of UDP header + payload
	Checksum uint16
	Payload []byte
}

const UDPHeaderLen = 8

func NewUDPSegment(srcPort, dstPort uint16, payload []byte) *UDPSegment {
	return &UDPSegment{
		SourcePort: srcPort,
		DestinationPort: dstPort,
		Length: uint16(UDPHeaderLen + len(payload)),
		Checksum: 0,
		Payload: append([]byte(nil), payload...),
	}
}

//serializes UDP segment to raw bytes
func (u *UDPSegment) ToBytes() []byte {
	out := make([]byte, UDPHeaderLen+len(u.Payload))

	binary.BigEndian.PutUint16(out[0:2], u.SourcePort)
	binary.BigEndian.PutUint16(out[2:4], u.DestinationPort)
	binary.BigEndian.PutUint16(out[4:6], u.Length)
	binary.BigEndian.PutUint16(out[6:8], u.Checksum)

	copy(out[UDPHeaderLen:], u.Payload)
	return out
}

//deserializes raw bytes into a UDP segment
func (u *UDPSegment) FromBytes(data []byte) error {
	if len(data) < UDPHeaderLen {
		return fmt.Errorf("UDP segment too short: need at least %d bytes, got %d", UDPHeaderLen, len(data))
	}

	u.SourcePort = binary.BigEndian.Uint16(data[0:2])
	u.DestinationPort = binary.BigEndian.Uint16(data[2:4])
	u.Length = binary.BigEndian.Uint16(data[4:6])
	u.Checksum = binary.BigEndian.Uint16(data[6:8])

	if int(u.Length) < UDPHeaderLen {
		return fmt.Errorf("invalid UDP length field: %d (minimum is %d)", u.Length, UDPHeaderLen)
	}

	// Extract payload
	payloadLen := int(u.Length) - UDPHeaderLen
	if payloadLen > len(data)-UDPHeaderLen {
		payloadLen = len(data) - UDPHeaderLen
	}

	u.Payload = make([]byte, payloadLen)
	copy(u.Payload, data[UDPHeaderLen:UDPHeaderLen+payloadLen])
	return nil
}

// converts a dotted-decimal IP string to a 4-byte array
func parseIPv4(ip string) ([4]byte, error) {
	var result [4]byte
	var octets [4]int
	
	n, err := fmt.Sscanf(ip, "%d.%d.%d.%d", &octets[0], &octets[1], &octets[2], &octets[3])
	if err != nil || n != 4 {
		return result, errors.New("invalid IPv4 address format")
	}
 
	for i := 0; i < 4; i++ {
		if octets[i] < 0 || octets[i] > 255 {
			return result, fmt.Errorf("invalid octet value: %d", octets[i])
		}
		result[i] = byte(octets[i])
	}
 
	return result, nil
}