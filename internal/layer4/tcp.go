package layer4

import (
	"encoding/binary"
	"fmt"
)

const TCPHeaderLen = 20

const (
	TCPFlagFIN uint8 = 0x01
	TCPFlagSYN uint8 = 0x02
	TCPFlagRST uint8 = 0x04
	TCPFlagPSH uint8 = 0x08
	TCPFlagACK uint8 = 0x10
)

type TCPSegment struct {
	SourcePort           uint16
	DestinationPort      uint16
	SequenceNumber       uint32
	AcknowledgmentNumber uint32
	Flags                uint8
	WindowSize           uint16
	Checksum             uint16
	UrgentPointer        uint16
	Payload              []byte
}

func NewTCPSegment(srcPort, dstPort uint16, seqNum, ackNum uint32, flags uint8, payload []byte) *TCPSegment {
	return &TCPSegment{
		SourcePort:           srcPort,
		DestinationPort:      dstPort,
		SequenceNumber:       seqNum,
		AcknowledgmentNumber: ackNum,
		Flags:                flags,
		WindowSize:           DefaultTCPWindowSize,
		Payload:              append([]byte(nil), payload...),
	}
}

func (s *TCPSegment) ToBytes() []byte {
	out := make([]byte, TCPHeaderLen+len(s.Payload))

	binary.BigEndian.PutUint16(out[0:2], s.SourcePort)
	binary.BigEndian.PutUint16(out[2:4], s.DestinationPort)
	binary.BigEndian.PutUint32(out[4:8], s.SequenceNumber)
	binary.BigEndian.PutUint32(out[8:12], s.AcknowledgmentNumber)
	out[12] = byte(TCPHeaderLen/4) << 4
	out[13] = s.Flags
	binary.BigEndian.PutUint16(out[14:16], s.WindowSize)
	binary.BigEndian.PutUint16(out[16:18], s.Checksum)
	binary.BigEndian.PutUint16(out[18:20], s.UrgentPointer)

	copy(out[TCPHeaderLen:], s.Payload)
	return out
}

func (s *TCPSegment) FromBytes(data []byte) error {
	if len(data) < TCPHeaderLen {
		return fmt.Errorf("TCP segment too short: need at least %d bytes, got %d", TCPHeaderLen, len(data))
	}

	dataOffset := int(data[12]>>4) * 4
	if dataOffset < TCPHeaderLen {
		return fmt.Errorf("invalid TCP data offset: %d bytes", dataOffset)
	}
	if len(data) < dataOffset {
		return fmt.Errorf("TCP segment shorter than data offset: got %d bytes, offset %d", len(data), dataOffset)
	}

	s.SourcePort = binary.BigEndian.Uint16(data[0:2])
	s.DestinationPort = binary.BigEndian.Uint16(data[2:4])
	s.SequenceNumber = binary.BigEndian.Uint32(data[4:8])
	s.AcknowledgmentNumber = binary.BigEndian.Uint32(data[8:12])
	s.Flags = data[13]
	s.WindowSize = binary.BigEndian.Uint16(data[14:16])
	s.Checksum = binary.BigEndian.Uint16(data[16:18])
	s.UrgentPointer = binary.BigEndian.Uint16(data[18:20])
	s.Payload = append(s.Payload[:0], data[dataOffset:]...)
	return nil
}

func (s *TCPSegment) CalculateChecksum(srcIP, dstIP string) (uint16, error) {
	srcIPBytes, err := parseIPv4(srcIP)
	if err != nil {
		return 0, fmt.Errorf("invalid source IP %q: %w", srcIP, err)
	}
	dstIPBytes, err := parseIPv4(dstIP)
	if err != nil {
		return 0, fmt.Errorf("invalid destination IP %q: %w", dstIP, err)
	}

	tcpLen := uint16(TCPHeaderLen + len(s.Payload))
	pseudoHeader := make([]byte, 12)
	copy(pseudoHeader[0:4], srcIPBytes[:])
	copy(pseudoHeader[4:8], dstIPBytes[:])
	pseudoHeader[8] = 0
	pseudoHeader[9] = 6
	binary.BigEndian.PutUint16(pseudoHeader[10:12], tcpLen)

	tcpBytes := s.ToBytes()
	binary.BigEndian.PutUint16(tcpBytes[16:18], 0)

	checksumData := append(pseudoHeader, tcpBytes...)
	return computeInternetChecksum(checksumData), nil
}

func (s *TCPSegment) ValidateChecksum(srcIP, dstIP string) bool {
	if s.Checksum == 0 {
		return false
	}

	calculated, err := s.CalculateChecksum(srcIP, dstIP)
	if err != nil {
		return false
	}
	return s.Checksum == calculated
}
