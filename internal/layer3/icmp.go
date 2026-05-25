package layer3

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"magi-system/internal/core"
	"magi-system/internal/layer4"
)

// stores reassembly tables per-host
var hostReassemblyTables = make(map[*core.Host]*ReassemblyTable)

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

// sequenceFromICMPErrorPayload extracts the original ICMP Echo sequence number
// from an ICMP error payload. ICMP errors contain 4 unused bytes, followed by
// the original IPv4 header and the first 8 bytes of the original payload.
func sequenceFromICMPErrorPayload(payload []byte) (uint16, bool) {
	if len(payload) < 32 {
		return 0, false
	}

	ihl := int(payload[4]&0x0F) * 4
	icmpStart := 4 + ihl

	if len(payload) < icmpStart+8 {
		return 0, false
	}

	seq := binary.BigEndian.Uint16(payload[icmpStart+6 : icmpStart+8])
	return seq, true
}

func SendPing(h *core.Host, targetIP string, seq uint16) {
	timestamp := time.Now().UnixNano()
	payload := make([]byte, 8)
	binary.BigEndian.PutUint64(payload, uint64(timestamp))

	icmpReq := NewICMPEchoRequest(1, seq, payload)
	cleanIP := strings.Split(h.IPAddress, "/")[0]

	ipPacket, err := NewIPPacket(
		cleanIP,
		targetIP,
		ProtocolICMP,
		DefaultTTL,
		icmpReq.ToBytes(),
	)
	if err != nil {
		fmt.Printf("[L3: ICMP] Failed to build ping packet: %v\n", err)
		return
	}
	h.SendIPPacket(targetIP, ipPacket.ToBytes())
}

func SendTraceroutePing(h *core.Host, targetIP string, seq uint16, ttl uint8) {
	timestamp := time.Now().UnixNano()
	payload := make([]byte, 8)
	binary.BigEndian.PutUint64(payload, uint64(timestamp))

	icmpReq := NewICMPEchoRequest(1, seq, payload)
	cleanIP := strings.Split(h.IPAddress, "/")[0]

	ipPacket, err := NewIPPacket(
		cleanIP,
		targetIP,
		ProtocolICMP,
		ttl,
		icmpReq.ToBytes(),
	)
	if err != nil {
		fmt.Printf("[L3: ICMP] Failed to build traceroute packet: %v\n", err)
		return
	}
	h.SendIPPacket(targetIP, ipPacket.ToBytes())
}

func AttachHostHooks(h *core.Host) {
	// create a reassembly table for this host
	reassemblyTable := NewReassemblyTable()
	hostReassemblyTables[h] = reassemblyTable

	h.OnReceiveIPv4 = func(host *core.Host, payload []byte) {
		ipPacket, err := FromBytes(payload)
		if err != nil {
			return
		}

		if !ValidateChecksum(ipPacket) {
			fmt.Printf("[L3: IPv4] Host %s dropped packet from %s: invalid IPv4 checksum\n", host.Name, ipPacket.SourceIP)
			return
		}

		// check if this is a fragment that needs reassembly
		if IsFragment(ipPacket) {
			reassembled, complete := reassemblyTable.ProcessFragment(host.Name, ipPacket)
			if !complete {
				return // wait for more fragments
			}
			ipPacket = reassembled
		}

		if ipPacket.Protocol == ProtocolICMP {
			icmpMsg := &ICMPMessage{}
			if err := icmpMsg.FromBytes(ipPacket.Payload); err != nil {
				return
			}

			cleanIP := strings.Split(host.IPAddress, "/")[0]

			switch icmpMsg.Type {
			case ICMPTypeEchoRequest:
				identifier := binary.BigEndian.Uint16(icmpMsg.Payload[0:2])
				seq := binary.BigEndian.Uint16(icmpMsg.Payload[2:4])
				originalData := icmpMsg.Payload[4:]

				reply := NewICMPEchoReply(identifier, seq, originalData)
				replyIP, _ := NewIPPacket(
					cleanIP, ipPacket.SourceIP, ProtocolICMP, DefaultTTL, reply.ToBytes(),
				)
				host.SendIPPacket(ipPacket.SourceIP, replyIP.ToBytes())

			case ICMPTypeEchoReply:
				seq := binary.BigEndian.Uint16(icmpMsg.Payload[2:4])
				originalData := icmpMsg.Payload[4:]

				if len(originalData) == 8 {
					sentTime := int64(binary.BigEndian.Uint64(originalData))
					rtt := time.Duration(time.Now().UnixNano() - sentTime)

					StoreTraceResult(host, TraceResult{
						Seq:      seq,
						SourceIP: ipPacket.SourceIP,
						Reached:  true,
						RTT:      rtt,
					})

					fmt.Printf("64 bytes from %s: icmp_seq=%d ttl=%d time=%v\n", ipPacket.SourceIP, seq, ipPacket.TTL, rtt)
				}

			case ICMPTypeTimeExceeded:
				if seq, ok := sequenceFromICMPErrorPayload(icmpMsg.Payload); ok {
					StoreTraceResult(host, TraceResult{
						Seq:      seq,
						SourceIP: ipPacket.SourceIP,
					})
				}
				fmt.Printf("Reply from %s: Time to live exceeded\n", ipPacket.SourceIP)

			case ICMPTypeDestinationUnreachable:
				if seq, ok := sequenceFromICMPErrorPayload(icmpMsg.Payload); ok {
					StoreTraceResult(host, TraceResult{
						Seq:      seq,
						SourceIP: ipPacket.SourceIP,
						Unreach:  true,
					})
				}
				fmt.Printf("Reply from %s: Destination Net/Host Unreachable\n", ipPacket.SourceIP)
			}
		} else if ipPacket.Protocol == ProtocolUDP {
			segment := &layer4.UDPSegment{}
			if err := segment.FromBytes(ipPacket.Payload); err != nil {
				fmt.Printf("[UDP] %s: Failed to parse UDP segment: %v\n", host.Name, err)
				return
			}

			if err := host.ReceiveUDP(segment, ipPacket.SourceIP); err != nil {
				return
			}
		} else {
			fmt.Printf("[L3: IPv4] Host %s received IPv4 packet from %s\n", host.Name, ipPacket.SourceIP)
		}
	}
}

// sets up the IP fragmentation callback on a host
func AttachFragmentHooks(h *core.Host) {
	h.OnFragmentIPv4 = func(deviceName string, ipPayload []byte, mtu int) ([][]byte, error) {
		packet, err := FromBytes(ipPayload)
		if err != nil {
			return nil, err
		}
		frags, err := FragmentPacketWithLog(deviceName, packet, mtu)
		if err != nil {
			return nil, err
		}
		result := make([][]byte, len(frags))
		for i, f := range frags {
			result[i] = f.ToBytes()
		}
		return result, nil
	}
}

// sets up the IP fragmentation callback on a router
func AttachRouterFragmentHooks(r *core.Router) {
	r.OnFragmentIPv4 = func(deviceName string, ipPayload []byte, mtu int) ([][]byte, error) {
		packet, err := FromBytes(ipPayload)
		if err != nil {
			return nil, err
		}
		frags, err := FragmentPacketWithLog(deviceName, packet, mtu)
		if err != nil {
			return nil, err
		}
		result := make([][]byte, len(frags))
		for i, f := range frags {
			result[i] = f.ToBytes()
		}
		return result, nil
	}
}
