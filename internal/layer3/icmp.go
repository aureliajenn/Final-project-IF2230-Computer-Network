package layer3

import (
	"encoding/binary"
	"errors"
)

const (
	ICMPTypeEchoReply              uint8 = 0
	ICMPTypeDestinationUnreachable uint8 = 3
	ICMPTypeEchoRequest            uint8 = 8
	ICMPTypeTimeExceeded           uint8 = 11
)

/*
 ICMPMessage = representasi struktur data pesan ICMP
*/
type ICMPMessage struct {
	Type     uint8 // 8: Echo Req, 0: Echo Reply, 3: Unreachable, 11: Time Exceeded
	Code     uint8
	Checksum uint16
	Payload  []byte
}

/*
 Serialisasi objek ICMPMessage menjadi deretan byte mentah.
 Otomatis menghitung ulang Checksum sebelum dikembalikan.
*/
func (m *ICMPMessage) ToBytes() []byte {
	// Header ICMP dasar = 4 byte (Type, Code, Checksum) + panjang payload
	out := make([]byte, 4+len(m.Payload))
	out[0] = m.Type
	out[1] = m.Code
	
	// Set Checksum awal ke 0 
	binary.BigEndian.PutUint16(out[2:4], 0)
	copy(out[4:], m.Payload)

	// Kalkulasi checksum
	m.Checksum = ComputeChecksum(out)
	
	// Masukkan hasil checksum kembali ke byte array
	binary.BigEndian.PutUint16(out[2:4], m.Checksum)

	return out
}

/*
 Deserialisasi byte mentah menjadi objek ICMPMessage.
*/
func (m *ICMPMessage) FromBytes(data []byte) error {
	if len(data) < 4 {
		return errors.New("ICMP message too short")
	}
	
	m.Type = data[0]
	m.Code = data[1]
	m.Checksum = binary.BigEndian.Uint16(data[2:4])
	
	m.Payload = make([]byte, len(data)-4)
	copy(m.Payload, data[4:])
	
	return nil
}

// CONSTRUCTOR

// Membuat pesan Ping (Type 8)
func NewICMPEchoRequest(identifier uint16, sequenceNum uint16, data []byte) *ICMPMessage {
	// Untuk Echo Request, 4 byte pertama payload adalah Identifier dan Sequence Number
	payload := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(payload[0:2], identifier)
	binary.BigEndian.PutUint16(payload[2:4], sequenceNum)
	copy(payload[4:], data)

	return &ICMPMessage{
		Type:    ICMPTypeEchoRequest,
		Code:    0,
		Payload: payload,
	}
}

// Membuat pesan error saat TTL habis (Type 11)
func NewICMPTimeExceeded(originalIPHeader []byte, originalPayload []byte) *ICMPMessage {
	// Standar ICMP Error: Payload berisi 4 byte unused (0), 
	// diikuti header IP asli, dan 8 byte pertama dari payload IP asli.
	payloadLen := len(originalIPHeader) + 8
	if len(originalPayload) < 8 {
		payloadLen = len(originalIPHeader) + len(originalPayload)
	}
	
	payload := make([]byte, 4+payloadLen)
	copy(payload[4:], originalIPHeader)
	copy(payload[4+len(originalIPHeader):], originalPayload)

	return &ICMPMessage{
		Type:    ICMPTypeTimeExceeded,
		Code:    0, // Code 0: TTL expired in transit
		Payload: payload,
	}
}

// Membuat pesan error saat rute tidak ditemukan (Type 3)
func NewICMPUnreachable(originalIPHeader []byte, originalPayload []byte) *ICMPMessage {
	payloadLen := len(originalIPHeader) + 8
	if len(originalPayload) < 8 {
		payloadLen = len(originalIPHeader) + len(originalPayload)
	}
	
	payload := make([]byte, 4+payloadLen)
	copy(payload[4:], originalIPHeader)
	copy(payload[4+len(originalIPHeader):], originalPayload)

	return &ICMPMessage{
		Type:    ICMPTypeDestinationUnreachable,
		Code:    0, // Code 0: Net Unreachable
		Payload: payload,
	}
}

// Mmbuat pesan balasan Ping (Type 0).
func NewICMPEchoReply(identifier uint16, sequenceNum uint16, data []byte) *ICMPMessage {
	// 2 byte Identifier, 2 byte Sequence Number, + data asli.
	payload := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(payload[0:2], identifier)
	binary.BigEndian.PutUint16(payload[2:4], sequenceNum)
	copy(payload[4:], data)

	return &ICMPMessage{
		Type:    ICMPTypeEchoReply, // 0
		Code:    0,
		Payload: payload,
	}
}