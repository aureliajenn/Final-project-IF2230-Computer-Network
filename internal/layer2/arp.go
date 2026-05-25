package layer2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	ARPMessageLength = 28
	ARPOpcodeRequest = 1  // Pemilik IP
	ARPOpcodeReply = 2    // MAC address
)

type ARPMessage struct {
	Opcode    uint16 // 1 = Request, 2 = Reply
	SenderMAC string 
	SenderIP  string
	TargetMAC string
	TargetIP  string
}

// ToBytes dari interface core.Packet.
func (m *ARPMessage) ToBytes() []byte {
	data, _ := m.ToBytesWithError()
	return data
}

// ToBytesWithError: struct ARPMessage menjadi deretan 28 byte
func (m *ARPMessage) ToBytesWithError() ([]byte, error) {
	out := make([]byte, ARPMessageLength)

	// 1. Hardware Type: Ethernet (bernilai 1, butuh 2 byte)
	binary.BigEndian.PutUint16(out[0:2], 1)
	// 2. Protocol Type: IPv4 (bernilai 0x0800, butuh 2 byte)
	binary.BigEndian.PutUint16(out[2:4], EtherTypeIPv4)
	// 3. Hardware Address Length: Panjang MAC = 6 byte
	out[4] = EthernetAddressLength
	// 4. Protocol Address Length: Panjang IPv4 = 4 byte
	out[5] = 4
	// 5. Opcode: Request (1) atau Reply (2)
	binary.BigEndian.PutUint16(out[6:8], m.Opcode)

	// 6. Sender MAC (Konversi dari string "aa:bb..." ke 6 byte mentah)
	smac, err := ParseMAC(m.SenderMAC)
	if err != nil {
		return nil, fmt.Errorf("invalid sender MAC: %w", err)
	}
	copy(out[8:14], smac[:])

	// 7. Sender IP (Konversi dari string "192..." ke 4 byte mentah)
	sip := net.ParseIP(m.SenderIP).To4()
	if sip == nil {
		return nil, errors.New("invalid sender IP")
	}
	copy(out[14:18], sip)

	// 8. Target MAC
	// Catatan: Jika ARP Request, Target MAC biasanya kosong.(set ke "00:00:00:00:00:00")
	targetMACStr := m.TargetMAC
	if targetMACStr == "" {
		targetMACStr = "00:00:00:00:00:00"
	}
	tmac, err := ParseMAC(targetMACStr)
	if err != nil {
		return nil, fmt.Errorf("invalid target MAC: %w", err)
	}
	copy(out[18:24], tmac[:])

	// 9. Target IP
	tip := net.ParseIP(m.TargetIP).To4()
	if tip == nil {
		return nil, errors.New("invalid target IP")
	}
	copy(out[24:28], tip)

	return out, nil
}

// FromBytes: merakit 28 byte dari kabel menjadi struct ARPMessage.
func (m *ARPMessage) FromBytes(data []byte) error {
	if len(data) < ARPMessageLength {
		return errors.New("arp message too short")
	}

	// ekstrak informasi dari posisi indeks byte yang spesifik
	m.Opcode = binary.BigEndian.Uint16(data[6:8])
	
	// membaca MAC
	m.SenderMAC = macBytesToString(data[8:14])
	
	// byte ke string IP
	m.SenderIP = net.IP(data[14:18]).String()
	
	m.TargetMAC = macBytesToString(data[18:24])
	m.TargetIP = net.IP(data[24:28]).String()

	return nil
}