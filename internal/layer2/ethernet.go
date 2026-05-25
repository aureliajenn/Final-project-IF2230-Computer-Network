package layer2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// panjang MAC address dalam byte
	EthernetAddressLength = 6

	// panjang header Ethernet biasa tanpa VLAN tag
	EthernetHeaderLength = 14

	// panjang header Ethernet kalau ada VLAN tag
	EthernetVLANHeaderLength = 18

	// alamat broadcast Ethernet buat kirim ke semua device satu segmen
	BroadcastMAC = "ff:ff:ff:ff:ff:ff"

	// EtherType buat payload IPv4
	EtherTypeIPv4 uint16 = 0x0800

	// EtherType buat payload ARP
	EtherTypeARP uint16 = 0x0806

	// EtherType penanda frame punya VLAN tag 802.1Q
	EtherTypeVLAN uint16 = 0x8100

	// VLAN ID maksimal karena field VLAN ID cuma 12 bit
	MaxVLANID uint16 = 4095
)

var (
	// error kalau byte frame belum cukup buat header Ethernet
	ErrEthernetFrameTooShort = errors.New("ethernet frame too short")

	// error kalau format MAC address tidak valid
	ErrInvalidMACAddress = errors.New("invalid MAC address")

	// error kalau VLAN ID di luar range yang boleh
	ErrInvalidVLANID = errors.New("invalid VLAN ID")
)

// EthernetFrame nyimpen header Ethernet dan payload mentahnya
type EthernetFrame struct {
	DestinationMAC string
	SourceMAC      string
	EtherType      uint16
	VLANID         *uint16
	Payload        []byte
}

// ToBytes versi kompatibel Packet, kalau error hasilnya nil
func (f *EthernetFrame) ToBytes() []byte {
	data, err := f.ToBytesWithError()
	if err != nil {
		return nil
	}
	return data
}

// kalau mau pake yang versi bisa ada error messagenya biar jelas
func (f *EthernetFrame) ToBytesWithError() ([]byte, error) {
	dst, err := ParseMAC(f.DestinationMAC)
	if err != nil {
		return nil, fmt.Errorf("invalid destination MAC: %w", err)
	}
	src, err := ParseMAC(f.SourceMAC)
	if err != nil {
		return nil, fmt.Errorf("invalid source MAC: %w", err)
	}

	headerLen := EthernetHeaderLength
	if f.VLANID != nil {
		if *f.VLANID > MaxVLANID {
			return nil, fmt.Errorf("%w: %d", ErrInvalidVLANID, *f.VLANID)
		}
		headerLen = EthernetVLANHeaderLength
	}

	out := make([]byte, headerLen+len(f.Payload))
	copy(out[0:6], dst[:])
	copy(out[6:12], src[:])

	if f.VLANID == nil {
		binary.BigEndian.PutUint16(out[12:14], f.EtherType)
		copy(out[14:], f.Payload)
		return out, nil
	}

	binary.BigEndian.PutUint16(out[12:14], EtherTypeVLAN)
	binary.BigEndian.PutUint16(out[14:16], *f.VLANID&MaxVLANID)
	binary.BigEndian.PutUint16(out[16:18], f.EtherType)
	copy(out[18:], f.Payload)
	return out, nil
}

// FromBytes bongkar byte mentah jadi isi EthernetFrame
func (f *EthernetFrame) FromBytes(data []byte) error {
	if len(data) < EthernetHeaderLength {
		return ErrEthernetFrameTooShort
	}

	f.DestinationMAC = macBytesToString(data[0:6])
	f.SourceMAC = macBytesToString(data[6:12])

	etherType := binary.BigEndian.Uint16(data[12:14])
	payloadStart := EthernetHeaderLength
	f.VLANID = nil

	if etherType == EtherTypeVLAN {
		if len(data) < EthernetVLANHeaderLength {
			return ErrEthernetFrameTooShort
		}
		tci := binary.BigEndian.Uint16(data[14:16])
		vlanID := tci & MaxVLANID
		f.VLANID = &vlanID
		f.EtherType = binary.BigEndian.Uint16(data[16:18])
		payloadStart = EthernetVLANHeaderLength
	} else {
		f.EtherType = etherType
	}

	f.Payload = make([]byte, len(data[payloadStart:]))
	copy(f.Payload, data[payloadStart:])
	return nil
}

// EthernetFrameFromBytes helper singkat buat parse frame dari byte mentah
func EthernetFrameFromBytes(data []byte) (*EthernetFrame, error) {
	frame := &EthernetFrame{}
	if err := frame.FromBytes(data); err != nil {
		return nil, err
	}
	return frame, nil
}

// IsBroadcastMAC ngecek apakah MAC ini alamat broadcast
func IsBroadcastMAC(mac string) bool {
	parsed, err := ParseMAC(mac)
	if err != nil {
		return false
	}
	return MACToString(parsed) == BroadcastMAC
}

// ParseMAC ubah string MAC jadi 6 byte supaya gampang dipakai header
func ParseMAC(mac string) ([EthernetAddressLength]byte, error) {
	var out [EthernetAddressLength]byte
	parts := strings.Split(mac, ":")
	if len(parts) != EthernetAddressLength {
		return out, ErrInvalidMACAddress
	}

	for i, part := range parts {
		if len(part) != 2 {
			return out, ErrInvalidMACAddress
		}
		value, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return out, fmt.Errorf("%w: %s", ErrInvalidMACAddress, mac)
		}
		out[i] = byte(value)
	}
	return out, nil
}

// MACToString ubah 6 byte MAC balik ke format aa:bb:cc:dd:ee:ff
func MACToString(mac [EthernetAddressLength]byte) string {
	parts := make([]string, EthernetAddressLength)
	for i := 0; i < EthernetAddressLength; i++ {
		parts[i] = fmt.Sprintf("%02x", mac[i])
	}
	return strings.Join(parts, ":")
}

// macBytesToString helper internal buat slice yang asalnya sudah dicek panjangnya
func macBytesToString(mac []byte) string {
	var fixed [EthernetAddressLength]byte
	copy(fixed[:], mac)
	return MACToString(fixed)
}
