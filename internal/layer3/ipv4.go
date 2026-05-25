package layer3

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
)

const (
	ProtocolICMP uint8 = 1
	ProtocolTCP  uint8 = 6
	ProtocolUDP  uint8 = 17
)

const IPv4HeaderLen = 20
const DefaultTTL uint8 = 64

// ipv4 flagss (3 bits in byte 6 of header)
const (
	FlagMoreFragments uint8 = 0x01 // MF (more fragments follow)
	FlagDontFragment  uint8 = 0x02 // DF (don't fragment)
)
const fragmentOffsetUnit = 8                  //granularity of the fragment offset field (8 bytes)
const minFragmentPayload = fragmentOffsetUnit //minimum payload a fragment can carry
var globalPacketID uint32                     // counter for ipv4 identification field

// returns a unique 16-bit identifier for an IP packet
func nextPacketID() uint16 {
	return uint16(atomic.AddUint32(&globalPacketID, 1))
}

type IPPacket struct {
	VersionIHL     uint8
	TOS            uint8
	TotalLen       uint16
	Identification uint16 // unique ID for reassembly
	Flags          uint8  // 3 bits: 0, DF, MF
	FragmentOffset uint16 // offset in 8-byte units
	TTL            uint8
	Protocol       uint8
	Checksum       uint16
	SourceIP       string
	DestIP         string
	Payload        []byte // can be nil for header-only packets
}

func NewIPPacket(srcIP, dstIP string, protocol uint8, ttl uint8, payload []byte) (*IPPacket, error) {
	if net.ParseIP(srcIP).To4() == nil {
		return nil, fmt.Errorf("invalid source IPv4 address: %q", srcIP)
	}
	if net.ParseIP(dstIP).To4() == nil {
		return nil, fmt.Errorf("invalid destination IPv4 address: %q", dstIP)
	}

	p := &IPPacket{
		VersionIHL:     0x45,
		TOS:            0,
		TotalLen:       uint16(IPv4HeaderLen + len(payload)),
		Identification: nextPacketID(),
		Flags:          0,
		FragmentOffset: 0,
		TTL:            ttl,
		Protocol:       protocol,
		Checksum:       0,
		SourceIP:       srcIP,
		DestIP:         dstIP,
		Payload:        append([]byte(nil), payload...),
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
	binary.BigEndian.PutUint16(hdr[4:6], p.Identification)
	flagsAndOffset := (uint16(p.Flags) << 13) | (p.FragmentOffset & 0x1FFF)
	binary.BigEndian.PutUint16(hdr[6:8], flagsAndOffset)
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
	identification := binary.BigEndian.Uint16(data[4:6])
	flagsAndOffset := binary.BigEndian.Uint16(data[6:8])
	flags := uint8(flagsAndOffset >> 13)
	fragmentOffset := flagsAndOffset & 0x1FFF

	payloadEnd := int(totalLen)
	if payloadEnd > len(data) {
		payloadEnd = len(data)
	}
	payload := make([]byte, payloadEnd-ihl)
	copy(payload, data[ihl:payloadEnd])

	p := &IPPacket{
		VersionIHL:     vIHL,
		TOS:            data[1],
		TotalLen:       totalLen,
		Identification: identification,
		Flags:          flags,
		FragmentOffset: fragmentOffset,
		TTL:            data[8],
		Protocol:       data[9],
		Checksum:       binary.BigEndian.Uint16(data[10:12]),
		SourceIP:       bytesToIP([4]byte{data[12], data[13], data[14], data[15]}),
		DestIP:         bytesToIP([4]byte{data[16], data[17], data[18], data[19]}),
		Payload:        payload,
	}
	return p, nil
}

// computes ipv4 checksum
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

// reports whether the given packet is a fragment (MF set or offset > 0)
func IsFragment(packet *IPPacket) bool {
	return packet.Flags&FlagMoreFragments != 0 || packet.FragmentOffset > 0
}

// reports whether the serialized IP packet exceeds the given MTU
func NeedsFragmentation(packet *IPPacket, mtu int) bool {
	return int(packet.TotalLen) > mtu
}

// splits an IP packet into fragments that fit within the given MTU (returns original packet in a single-element slice if no fragmentation is needed)
func FragmentPacket(packet *IPPacket, mtu int) ([]*IPPacket, error) {
	if mtu < IPv4HeaderLen+minFragmentPayload {
		return nil, fmt.Errorf("MTU %d is too small (minimum %d)", mtu, IPv4HeaderLen+minFragmentPayload)
	}

	totalIPSize := int(packet.TotalLen)
	if totalIPSize <= mtu {
		return []*IPPacket{packet}, nil
	}

	headerLen := packet.HeaderLen()
	originalPayload := packet.Payload

	// max payload per fragment
	maxPayloadPerFragment := ((mtu - headerLen) / fragmentOffsetUnit) * fragmentOffsetUnit
	if maxPayloadPerFragment <= 0 {
		return nil, fmt.Errorf("MTU %d too small for header length %d", mtu, headerLen)
	}

	baseOffset := packet.FragmentOffset
	var fragments []*IPPacket
	offset := 0
	remaining := len(originalPayload)

	for remaining > 0 {
		payloadSize := maxPayloadPerFragment
		isLast := false

		if remaining <= maxPayloadPerFragment {
			payloadSize = remaining
			isLast = true
		}

		fragPayload := make([]byte, payloadSize)
		copy(fragPayload, originalPayload[offset:offset+payloadSize])

		var flags uint8
		if !isLast {
			flags = FlagMoreFragments
		} else if packet.Flags&FlagMoreFragments != 0 {
			flags = FlagMoreFragments
		}

		frag := &IPPacket{
			VersionIHL:     packet.VersionIHL,
			TOS:            packet.TOS,
			TotalLen:       uint16(headerLen + payloadSize),
			Identification: packet.Identification,
			Flags:          flags,
			FragmentOffset: baseOffset + uint16(offset/fragmentOffsetUnit),
			TTL:            packet.TTL,
			Protocol:       packet.Protocol,
			Checksum:       0,
			SourceIP:       packet.SourceIP,
			DestIP:         packet.DestIP,
			Payload:        fragPayload,
		}

		frag.RecomputeChecksum()
		fragments = append(fragments, frag)

		offset += payloadSize
		remaining -= payloadSize
	}

	return fragments, nil
}

// FragmentPacket with logging
func FragmentPacketWithLog(deviceName string, packet *IPPacket, mtu int) ([]*IPPacket, error) {
	fmt.Printf("[L3: FRAG] %s Packet size %d > MTU %d. Fragmenting...\n",
		deviceName, packet.TotalLen, mtu)

	fragments, err := FragmentPacket(packet, mtu)
	if err != nil {
		fmt.Printf("[L3: FRAG] %s Fragmentation failed: %v\n", deviceName, err)
		return nil, err
	}

	for i, frag := range fragments {
		mfStr := "0"
		if frag.Flags&FlagMoreFragments != 0 {
			mfStr = "1"
		}
		fmt.Printf("[L3: FRAG] %s Fragment #%d: id=%d offset=%d MF=%s size=%d (payload=%d)\n",
			deviceName, i+1, frag.Identification, frag.FragmentOffset,
			mfStr, frag.TotalLen, len(frag.Payload))
	}

	return fragments, nil
}

// uniquely identifies a group of fragments belonging to the same original IP datagram
type reassemblyKey struct {
	SourceIP       string
	DestIP         string
	Protocol       uint8
	Identification uint16
}

// stores the fragments received so far for one datagram
type reassemblyEntry struct {
	fragments map[uint16]*IPPacket
	lastSeen  bool
	totalLen  int
}

// holds incomplete fragment groups awaiting reassembly
type ReassemblyTable struct {
	mu      sync.Mutex
	entries map[reassemblyKey]*reassemblyEntry
}

// creates a new, empty reassembly table
func NewReassemblyTable() *ReassemblyTable {
	return &ReassemblyTable{entries: make(map[reassemblyKey]*reassemblyEntry)}
}

// accepts an incoming IP fragment and attempts reassembly
func (rt *ReassemblyTable) ProcessFragment(deviceName string, packet *IPPacket) (*IPPacket, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	key := reassemblyKey{
		SourceIP:       packet.SourceIP,
		DestIP:         packet.DestIP,
		Protocol:       packet.Protocol,
		Identification: packet.Identification,
	}

	entry, exists := rt.entries[key]
	if !exists {
		entry = &reassemblyEntry{
			fragments: make(map[uint16]*IPPacket),
		}
		rt.entries[key] = entry
	}

	entry.fragments[packet.FragmentOffset] = packet

	fmt.Printf("[L3: REASM] %s Received fragment id=%d offset=%d MF=%d (%d bytes)\n", deviceName, packet.Identification, packet.FragmentOffset, boolToInt(packet.Flags&FlagMoreFragments != 0), len(packet.Payload))

	if packet.Flags&FlagMoreFragments == 0 {
		entry.lastSeen = true
		entry.totalLen = int(packet.FragmentOffset)*fragmentOffsetUnit + len(packet.Payload)
	}

	// check completeness
	if !entry.lastSeen {
		fmt.Printf("[L3: REASM] %s Reassembly progress for id=%d: %d/? fragments\n", deviceName, packet.Identification, len(entry.fragments))
		return nil, false
	}

	// check if we have all bytes from 0 to totalLen
	if !isReassemblyComplete(entry) {
		fmt.Printf("[L3: REASM] %s Reassembly progress for id=%d: %d fragments received, waiting for more\n", deviceName, packet.Identification, len(entry.fragments))
		return nil, false
	}
	reassembled := reassembleEntry(entry)
	fmt.Printf("[L3: REASM] %s Successfully reassembled packet id=%d (%d bytes total)\n", deviceName, packet.Identification, reassembled.TotalLen)
	delete(rt.entries, key)
	return reassembled, true
}

// checks whether all fragment offsets cover the full payload (offset 0 - totalLen)
func isReassemblyComplete(entry *reassemblyEntry) bool {
	if !entry.lastSeen {
		return false
	}

	// sort fragments by offset
	offsets := make([]uint16, 0, len(entry.fragments))
	for off := range entry.fragments {
		offsets = append(offsets, off)
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })

	// check if contiguous
	expectedOffset := 0
	for _, off := range offsets {
		fragStart := int(off) * fragmentOffsetUnit
		if fragStart > expectedOffset { // gap detected
			return false
		}
		frag := entry.fragments[off]
		fragEnd := fragStart + len(frag.Payload)
		if fragEnd > expectedOffset {
			expectedOffset = fragEnd
		}
	}

	return expectedOffset >= entry.totalLen
}

// constructs the original IP packet from a complete set of fragments
func reassembleEntry(entry *reassemblyEntry) *IPPacket {
	// sort fragments by offset
	offsets := make([]uint16, 0, len(entry.fragments))
	for off := range entry.fragments {
		offsets = append(offsets, off)
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })

	// build reassembled payload
	payload := make([]byte, entry.totalLen)
	for _, off := range offsets {
		frag := entry.fragments[off]
		fragStart := int(off) * fragmentOffsetUnit
		copy(payload[fragStart:], frag.Payload)
	}

	// use the first fragment as the basis for header fields
	firstFrag := entry.fragments[offsets[0]]

	reassembled := &IPPacket{
		VersionIHL:     firstFrag.VersionIHL,
		TOS:            firstFrag.TOS,
		TotalLen:       uint16(firstFrag.HeaderLen() + entry.totalLen),
		Identification: firstFrag.Identification,
		Flags:          0,
		FragmentOffset: 0,
		TTL:            firstFrag.TTL,
		Protocol:       firstFrag.Protocol,
		Checksum:       0,
		SourceIP:       firstFrag.SourceIP,
		DestIP:         firstFrag.DestIP,
		Payload:        payload,
	}

	reassembled.RecomputeChecksum()
	return reassembled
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

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
