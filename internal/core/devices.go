package core

import (
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"sync"

	"magi-system/internal/layer2"
	"magi-system/internal/layer4"
	"magi-system/internal/middleboxes"
)

// called when an IP payload exceeds the link MTU and returns a list of fragmented IP payloads
type FragmentHook func(deviceName string, ipPayload []byte, mtu int) ([][]byte, error)

type Host struct {
	*Node
	IPAddress      string
	DefaultGateway string
	ARPCache       map[string]string
	PacketQueue    map[string][][]byte

	OnReceiveIPv4  func(host *Host, payload []byte)
	OnFragmentIPv4 FragmentHook
	portRegistry   map[uint16]bool
	portHandlers   map[uint16]func([]byte, string)
	portHandlersEx map[uint16]func([]byte, string, uint16) // (payload, srcIP, srcPort)
	nextRandomPort uint16
	portMutex      sync.Mutex

	TCPSockets map[uint16]*layer4.TCPSocket
}

func NewHost(name string) *Host {
	h := &Host{
		Node:           NewNode(name, NodeTypeHost),
		ARPCache:       make(map[string]string),
		PacketQueue:    make(map[string][][]byte),
		portRegistry:   make(map[uint16]bool),
		portHandlers:   make(map[uint16]func([]byte, string)),
		portHandlersEx: make(map[uint16]func([]byte, string, uint16)),
		nextRandomPort: uint16(10000 + rand.Intn(1000)),
		TCPSockets:     make(map[uint16]*layer4.TCPSocket),
	}
	h.Node.Device = h
	return h
}

func (h *Host) cleanIP() string {
	return strings.Split(h.IPAddress, "/")[0]
}

// processes an incoming UDP segment
func (h *Host) ReceiveUDP(segment *layer4.UDPSegment, srcIP string) error {
	dstIP := h.cleanIP()
	if !segment.ValidateChecksum(srcIP, dstIP) {
		fmt.Printf("[UDP] %s: Checksum validation failed for packet from %s:%d\n",
			h.Name, srcIP, segment.SourcePort)
		return fmt.Errorf("UDP checksum validation failed")
	}

	fmt.Printf("[UDP] %s received from %s:%d -> :%d (%d bytes)\n",
		h.Name, srcIP, segment.SourcePort, segment.DestinationPort, len(segment.Payload))

	h.portMutex.Lock()
	handlerEx, exExists := h.portHandlersEx[segment.DestinationPort]
	handler, exists := h.portHandlers[segment.DestinationPort]
	h.portMutex.Unlock()

	//prefers enhanced handler (with source port) if registered
	if exExists {
		handlerEx(segment.Payload, srcIP, segment.SourcePort)
		return nil
	}

	if !exists {
		fmt.Printf("[UDP] %s: No handler bound to port %d, packet dropped\n",
			h.Name, segment.DestinationPort)
		return fmt.Errorf("no handler for port %d", segment.DestinationPort)
	}

	handler(segment.Payload, srcIP)
	return nil
}

// processes an incoming TCP segment
func (h *Host) ReceiveTCP(segment *layer4.TCPSegment, srcIP string) error {
	sock, exists := h.TCPSockets[segment.DestinationPort]
	if !exists {
		fmt.Printf("[TCP] %s: No socket bound to port %d, packet dropped\n",
			h.Name, segment.DestinationPort)
		return fmt.Errorf("no TCP socket for port %d", segment.DestinationPort)
	}
	return sock.HandleSegmentFrom(srcIP, segment)
}

// allocates a random ephemeral port (10000-65535) that's not in use
func (h *Host) AllocatePort() uint16 {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()

	const maxAttempts = 100
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if h.nextRandomPort < 10000 {
			h.nextRandomPort = 10000
		}

		port := h.nextRandomPort
		h.nextRandomPort++

		if !h.portRegistry[port] {
			h.portRegistry[port] = true
			return port
		}
	}

	for port := uint16(10000); port < 65535; port++ {
		if !h.portRegistry[port] {
			h.portRegistry[port] = true
			h.nextRandomPort = port + 1
			return port
		}
	}

	panic("no available UDP ports")
}

// binds a handler function to a specific port
func (h *Host) BindPort(port uint16, handler func([]byte, string)) error {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()

	if h.portRegistry[port] {
		return fmt.Errorf("port %d already in use", port)
	}

	h.portRegistry[port] = true
	h.portHandlers[port] = handler

	fmt.Printf("[UDP] %s: Bound to port %d\n", h.Name, port)
	return nil
}

// releases a port and removes its handler
func (h *Host) UnbindPort(port uint16) error {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()

	if !h.portRegistry[port] {
		return fmt.Errorf("port %d is not bound", port)
	}

	delete(h.portRegistry, port)
	delete(h.portHandlers, port)

	fmt.Printf("[UDP] %s: Unbound port %d\n", h.Name, port)
	return nil
}

// returns a reference to the host's port mutex
func (h *Host) PortMutex() *sync.Mutex {
	return &h.portMutex
}

// checks whether a port is currently registered
func (h *Host) IsPortInUse(port uint16) bool {
	return h.portRegistry[port]
}

// marks a port as in-use without assigning a handler
func (h *Host) ReservePort(port uint16) {
	h.portRegistry[port] = true
}

// marks a port as available and removes any handler
func (h *Host) ReleasePort(port uint16) {
	delete(h.portRegistry, port)
	delete(h.portHandlers, port)
}

// registers the callback for a port
func (h *Host) SetPortHandler(port uint16, handler func([]byte, string)) {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()
	h.portHandlers[port] = handler
}

// removes the callback for a port
func (h *Host) RemovePortHandler(port uint16) {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()
	delete(h.portHandlers, port)
}

// returns the handler for a given port
func (h *Host) GetPortHandler(port uint16) func([]byte, string) {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()
	return h.portHandlers[port]
}

// registers an enhanced UDP handler that also receives the source port
func (h *Host) SetPortHandlerEx(port uint16, handler func([]byte, string, uint16)) {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()
	h.portHandlersEx[port] = handler
}

// removes the enhanced handler for a port
func (h *Host) RemovePortHandlerEx(port uint16) {
	h.portMutex.Lock()
	defer h.portMutex.Unlock()
	delete(h.portHandlersEx, port)
}

func sameSubnetCIDR(localCIDR, targetIP string) bool {
	ipPart, prefixPart, ok := strings.Cut(localCIDR, "/")
	if !ok {
		return false
	}

	local, ok := ipv4ToUint32(ipPart)
	if !ok {
		return false
	}

	target, ok := ipv4ToUint32(targetIP)
	if !ok {
		return false
	}

	prefixLen, err := strconv.Atoi(prefixPart)
	if err != nil || prefixLen < 0 || prefixLen > 32 {
		return false
	}

	var mask uint32
	if prefixLen == 0 {
		mask = 0
	} else {
		mask = ^uint32(0) << (32 - prefixLen)
	}

	return local&mask == target&mask
}

func ipv4ToUint32(ip string) (uint32, bool) {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) != 4 {
		return 0, false
	}

	var out uint32
	for _, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || value > 255 {
			return 0, false
		}
		out = (out << 8) | uint32(value)
	}

	return out, true
}

// handles fragmentation and sends IP payload(s) as Ethernet frame(s).
func (h *Host) sendIPFrames(outIface *Interface, targetMAC string, payload []byte) {
	link := outIface.GetLink()
	if link == nil {
		return
	}

	mtu := link.GetMTU()
	payloads := [][]byte{payload}

	if len(payload) > mtu && h.OnFragmentIPv4 != nil {
		frags, err := h.OnFragmentIPv4(h.Name, payload, mtu)
		if err != nil {
			fmt.Printf("[L3: FRAG] Host %s fragmentation failed: %v\n", h.Name, err)
			return
		}
		payloads = frags
	}

	for _, p := range payloads {
		frame := &layer2.EthernetFrame{
			DestinationMAC: targetMAC,
			SourceMAC:      outIface.MAC,
			EtherType:      layer2.EtherTypeIPv4,
			Payload:        p,
		}
		outIface.Send(frame.ToBytes())
	}
}

// Dipanggil oleh layer 3 saat ingin mengirim data
func (h *Host) SendIPPacket(targetIP string, payload []byte) {
	ifaces := h.Interfaces()
	if len(ifaces) == 0 || !ifaces[0].IsConnected() {
		fmt.Printf("[L2: IPv4] Host %s failed to send, cable not connected.\n", h.Name)
		return
	}
	outIface := ifaces[0]

	nextHopIP := targetIP
	if !sameSubnetCIDR(h.IPAddress, targetIP) {
		if h.DefaultGateway == "" {
			fmt.Printf("[L3: IPv4] Host %s has no default gateway for %s\n", h.Name, targetIP)
			return
		}
		nextHopIP = h.DefaultGateway
	}

	// 1. Cek MAC tujuan sudah ada di ARP Cache
	targetMAC, exists := h.ARPCache[nextHopIP]
	if exists {
		// Cache HIT! Bungkus ke Ethernet Frame dan kirim (with fragmentation).
		fmt.Printf("[L2: IPv4] Host %s sending IP packet to %s via %s (Cache Hit: %s)\n", h.Name, targetIP, nextHopIP, targetMAC)
		h.sendIPFrames(outIface, targetMAC, payload)
		return
	}

	// 2. Cache MISS! Masukkan data ke Queue
	fmt.Printf("[L2: ARP] Host %s queueing IP packet for %s via %s (Cache Miss)\n", h.Name, targetIP, nextHopIP)
	h.PacketQueue[nextHopIP] = append(h.PacketQueue[nextHopIP], payload)

	// 3. Bangun dan kirim pesan ARP Request secara Broadcast
	arpReq := &layer2.ARPMessage{
		Opcode:    layer2.ARPOpcodeRequest,
		SenderMAC: outIface.MAC,
		SenderIP:  h.cleanIP(),
		TargetMAC: "", // Akan diubah jadi nol (00:00:...) oleh ToBytes()
		TargetIP:  nextHopIP,
	}

	frame := &layer2.EthernetFrame{
		DestinationMAC: layer2.BroadcastMAC,
		SourceMAC:      outIface.MAC,
		EtherType:      layer2.EtherTypeARP,
		Payload:        arpReq.ToBytes(),
	}

	fmt.Printf("[L2: ARP] Host %s broadcasting ARP Request for %s...\n", h.Name, nextHopIP)
	outIface.Send(frame.ToBytes())
}

func (h *Host) HandleReceive(iface *Interface, data []byte) {
	// Bongkar byte menjadi Ethernet Frame
	frame, err := layer2.EthernetFrameFromBytes(data)
	if err != nil {
		return
	}

	dst := strings.ToLower(frame.DestinationMAC)
	own := strings.ToLower(iface.MAC)

	if dst != own && !layer2.IsBroadcastMAC(dst) {
		return
	}

	// Filter
	if frame.EtherType == layer2.EtherTypeARP {
		arp := &layer2.ARPMessage{}
		if err := arp.FromBytes(frame.Payload); err != nil {
			return
		}

		// Pastikan ARP memang ditujukan untuk IP Host ini
		if arp.TargetIP != h.cleanIP() {
			return
		}

		// Skenario A: Menerima ARP Request dari orang lain
		if arp.Opcode == layer2.ARPOpcodeRequest {
			fmt.Printf("[L2: ARP] Host %s received ARP Request from %s, replying with MAC...\n", h.Name, arp.SenderIP)

			h.ARPCache[arp.SenderIP] = arp.SenderMAC

			// Buat balasan
			reply := &layer2.ARPMessage{
				Opcode:    layer2.ARPOpcodeReply,
				SenderMAC: iface.MAC,
				SenderIP:  h.cleanIP(),
				TargetMAC: arp.SenderMAC,
				TargetIP:  arp.SenderIP,
			}

			replyFrame := &layer2.EthernetFrame{
				DestinationMAC: arp.SenderMAC,
				SourceMAC:      iface.MAC,
				EtherType:      layer2.EtherTypeARP,
				Payload:        reply.ToBytes(),
			}
			iface.Send(replyFrame.ToBytes())
		}

		// Skenario B: Menerima ARP Reply dari target yang dicari
		if arp.Opcode == layer2.ARPOpcodeReply {
			fmt.Printf("[L2: ARP] Host %s received ARP Reply: %s is at %s\n", h.Name, arp.SenderIP, arp.SenderMAC)

			// 1. Simpan ke Cache
			h.ARPCache[arp.SenderIP] = arp.SenderMAC

			// 2. Cek apakah ada antrean yang tertahan untuk IP tersebut
			if queuedPackets, ok := h.PacketQueue[arp.SenderIP]; ok {
				fmt.Printf("[L2: ARP] Host %s releasing %d queued packet(s) for %s\n", h.Name, len(queuedPackets), arp.SenderIP)

				for _, payload := range queuedPackets {
					h.sendIPFrames(iface, arp.SenderMAC, payload)
				}
				// 3. Hapus antrean karena sudah dikirim semua
				delete(h.PacketQueue, arp.SenderIP)
			}
		}
	} else if frame.EtherType == layer2.EtherTypeIPv4 {
		// [REVISI]: Serahkan pemrosesan IPv4 ke Hook L3
		if h.OnReceiveIPv4 != nil {
			h.OnReceiveIPv4(h, frame.Payload)
		} else {
			fmt.Printf("[L2: IPv4] Host %s successfully received IPv4 packet from MAC %s\n", h.Name, frame.SourceMAC)
			fmt.Printf("\n")
		}
	}
}

type VLAN struct {
	Port   int
	Mode   string
	VLANID int
}

type Switch struct {
	*Node
	NumPorts int
	VLANs    []VLAN
	MACTable map[string]string
}

func NewSwitch(name string) *Switch {
	s := &Switch{
		Node:     NewNode(name, NodeTypeSwitch),
		MACTable: make(map[string]string),
	}
	s.Node.Device = s
	return s
}

func (s *Switch) ValidateConfig() error {
	if s == nil {
		return fmt.Errorf("switch is nil")
	}

	if s.NumPorts < 0 {
		return fmt.Errorf("switch %s num_ports must be non-negative", s.Name)
	}

	seenPorts := make(map[int]bool)
	for _, vlan := range s.VLANs {
		if vlan.Port <= 0 {
			return fmt.Errorf("switch %s vlan port must be positive", s.Name)
		}

		if seenPorts[vlan.Port] {
			return fmt.Errorf("switch %s has duplicate VLAN config for port %d", s.Name, vlan.Port)
		}
		seenPorts[vlan.Port] = true

		if s.NumPorts > 0 && vlan.Port > s.NumPorts {
			return fmt.Errorf("switch %s vlan port %d exceeds num_ports %d", s.Name, vlan.Port, s.NumPorts)
		}

		mode := strings.ToLower(strings.TrimSpace(vlan.Mode))
		if mode == "" {
			mode = "access"
		}

		switch mode {
		case "access":
			vlanID := vlan.VLANID
			if vlanID == 0 {
				vlanID = 1
			}
			if vlanID < 1 || vlanID > int(layer2.MaxVLANID) {
				return fmt.Errorf("switch %s access port %d has invalid vlan_id %d", s.Name, vlan.Port, vlan.VLANID)
			}

		case "trunk":
			if vlan.VLANID != 0 {
				return fmt.Errorf("switch %s trunk port %d must not set vlan_id", s.Name, vlan.Port)
			}

		default:
			return fmt.Errorf("switch %s port %d has invalid VLAN mode %q", s.Name, vlan.Port, vlan.Mode)
		}
	}

	return nil
}

// getPortConfig mengambil konfigurasi VLAN untuk sebuah port switch.
// Jika port tidak dikonfigurasi eksplisit, port dianggap access port di VLAN 1.
func (s *Switch) getPortConfig(portName string) VLAN {
	portNum, err := strconv.Atoi(portName)
	if err != nil {
		return VLAN{Mode: "access", VLANID: 1}
	}
	for _, v := range s.VLANs {
		if v.Port == portNum {
			v.Mode = strings.ToLower(v.Mode)
			if v.Mode == "" {
				v.Mode = "access"
			}
			if v.Mode == "access" && v.VLANID == 0 {
				v.VLANID = 1
			}
			return v
		}
	}
	return VLAN{Port: portNum, Mode: "access", VLANID: 1}
}

// ingressVLAN menentukan VLAN internal dari frame yang masuk.
// Access port mengklasifikasikan frame untagged memakai VLAN port.
// Trunk port wajib menerima frame bertag dan memakai tag tersebut sebagai VLAN ID.
func (s *Switch) ingressVLAN(portName string, frame *layer2.EthernetFrame) (int, bool) {
	cfg := s.getPortConfig(portName)
	if cfg.Mode == "trunk" {
		if frame.VLANID == nil {
			return 0, false
		}
		return int(*frame.VLANID), true
	}

	if frame.VLANID != nil {
		return 0, false
	}
	return cfg.VLANID, true
}

// frameForEgress membangun byte frame yang akan keluar dari port tertentu.
// Frame ke trunk port diberi VLAN tag.
// Frame ke access port dilepas tag-nya dan hanya dikirim jika VLAN port cocok.
func (s *Switch) frameForEgress(portName string, vlanID int, frame *layer2.EthernetFrame) []byte {
	cfg := s.getPortConfig(portName)
	out := *frame

	if cfg.Mode == "trunk" {
		tag := uint16(vlanID)
		out.VLANID = &tag
	} else {
		if cfg.VLANID != vlanID {
			return nil
		}
		out.VLANID = nil
	}

	return out.ToBytes()
}

func (s *Switch) HandleReceive(iface *Interface, data []byte) {
	// 1. Bongkar paket menjadi Ethernet Frame
	frame, err := layer2.EthernetFrameFromBytes(data)
	if err != nil {
		return
	}

	portName := iface.Name
	vlanID, ok := s.ingressVLAN(portName, frame)
	if !ok {
		return
	}

	// 2. MAC Learning: Catat yang baru saja mengirim data
	// vlan_id:mac_address
	macKey := fmt.Sprintf("%d:%s", vlanID, frame.SourceMAC)
	s.MACTable[macKey] = portName

	// 3. Tentukan Tujuan (Forwarding atau Flooding)
	dstKey := fmt.Sprintf("%d:%s", vlanID, frame.DestinationMAC)
	targetPort, isKnown := s.MACTable[dstKey]
	isBroadcast := layer2.IsBroadcastMAC(frame.DestinationMAC)

	if isBroadcast || !isKnown {
		// FLOODING: Kirim ke semua port di VLAN yang sama, kecuali port asal
		fmt.Printf("[L2: ETH] Switch %s Flooding frame from Port %s (VLAN %d)\n", s.Name, portName, vlanID)

		for _, otherIface := range s.Interfaces() {
			if otherIface.Name == portName {
				continue
			}
			outBytes := s.frameForEgress(otherIface.Name, vlanID, frame)
			if outBytes != nil {
				otherIface.Send(outBytes)
			}
		}
	} else {
		// FORWARDING: Kirim hanya ke port spesifik
		fmt.Printf("[L2: ETH] Switch %s Forwarding frame from Port %s to Port %s (VLAN %d)\n", s.Name, portName, targetPort, vlanID)
		if targetIface := s.GetInterface(targetPort); targetIface != nil {
			outBytes := s.frameForEgress(targetIface.Name, vlanID, frame)
			if outBytes != nil {
				targetIface.Send(outBytes)
			}
		}
	}
}

type ACLAction string

const (
	ACLPermit ACLAction = "permit"
	ACLDeny   ACLAction = "deny"
)

type ACLDirection string

const (
	ACLIn  ACLDirection = "in"
	ACLOut ACLDirection = "out"
)

type ACLRule struct {
	ACLID      int
	Seq        int
	Action     ACLAction
	SrcCIDR    string
	DstCIDR    string
	Protocol   string
	SourcePort *uint16
	DestPort   *uint16
}

type ACLBinding struct {
	InACL  int
	OutACL int
}

const (
	RouteSourceStatic = "static"
	RouteSourceRIP    = "rip"
)

type Route struct {
	Destination string
	NextHop     string
	Interface   int
	Metric      int
	Source      string
}

type RouterIfaceConfig struct {
	Port      int
	VLANID    int
	IPAddress string
}

type Router struct {
	*Node
	RouterInterfaces map[int]RouterIfaceConfig
	RoutingTable     []Route
	RIPEnabled       bool
	ReceiveHandler   func(*Interface, []byte)
	ARPCache         map[string]string
	PacketQueue      map[string][][]byte
	OnFragmentIPv4   FragmentHook
	ACLs             map[int][]ACLRule
	ACLBindings      map[int]ACLBinding
	NATTable         *middleboxes.NATTable
}

func NewRouter(name string) *Router {
	r := &Router{
		Node:             NewNode(name, NodeTypeRouter),
		RouterInterfaces: make(map[int]RouterIfaceConfig),
		ARPCache:         make(map[string]string),
		PacketQueue:      make(map[string][][]byte),
		ACLs:             make(map[int][]ACLRule),
		ACLBindings:      make(map[int]ACLBinding),
	}
	r.Node.Device = r
	return r
}

func (r *Router) HandleReceive(iface *Interface, data []byte) {
	frame, err := layer2.EthernetFrameFromBytes(data)
	if err != nil {
		return
	}

	physicalPortNum, _ := strconv.Atoi(iface.Name)
	incomingVLAN := 0
	if frame.VLANID != nil {
		incomingVLAN = int(*frame.VLANID)
	}

	// 1. Menangani L2 (ARP) secara langsung di dalam core perangkat Router
	if frame.EtherType == layer2.EtherTypeARP {
		arp := &layer2.ARPMessage{}
		if err := arp.FromBytes(frame.Payload); err != nil {
			return
		}

		var activeSubConfig *RouterIfaceConfig
		for _, config := range r.RouterInterfaces {
			confPort := config.Port
			if confPort == 0 {
				confPort = physicalPortNum
			}

			if confPort == physicalPortNum && config.VLANID == incomingVLAN {
				c := config
				activeSubConfig = &c
				break
			}
		}

		// Drop L2 packet jika tidak ada sub-interface untuk VLAN ini
		if activeSubConfig == nil {
			return
		}

		cleanIP := strings.Split(activeSubConfig.IPAddress, "/")[0]
		if arp.TargetIP != cleanIP {
			return
		}

		if arp.Opcode == layer2.ARPOpcodeRequest {
			// Jawab request dengan MAC Interface Router
			reply := &layer2.ARPMessage{
				Opcode:    layer2.ARPOpcodeReply,
				SenderMAC: iface.MAC,
				SenderIP:  cleanIP,
				TargetMAC: arp.SenderMAC,
				TargetIP:  arp.SenderIP,
			}
			replyFrame := &layer2.EthernetFrame{
				DestinationMAC: arp.SenderMAC,
				SourceMAC:      iface.MAC,
				EtherType:      layer2.EtherTypeARP,
				VLANID:         frame.VLANID,
				Payload:        reply.ToBytes(),
			}
			iface.Send(replyFrame.ToBytes())

		} else if arp.Opcode == layer2.ARPOpcodeReply {
			// Simpan hasil ke cache dan kirim paket yang tertunda
			r.ARPCache[arp.SenderIP] = arp.SenderMAC
			if queuedPackets, ok := r.PacketQueue[arp.SenderIP]; ok {
				for _, payload := range queuedPackets {
					outFrame := &layer2.EthernetFrame{
						DestinationMAC: arp.SenderMAC,
						SourceMAC:      iface.MAC,
						EtherType:      layer2.EtherTypeIPv4,
						VLANID:         frame.VLANID,
						Payload:        payload,
					}
					iface.Send(outFrame.ToBytes())
				}
				delete(r.PacketQueue, arp.SenderIP)
			}
		}
		return
	}

	// 2. Jika merupakan lalu lintas IPv4 biasa, teruskan ke Routing Engine di L3
	if r.ReceiveHandler != nil {
		r.ReceiveHandler(iface, data)
	}
}

func (r *Router) ForwardIPPacket(outSubIfaceID int, nextHopIP string, payload []byte) {
	subConfig, ok := r.RouterInterfaces[outSubIfaceID]
	if !ok {
		return
	}

	physicalPort := subConfig.Port
	if physicalPort == 0 {
		physicalPort = outSubIfaceID
	}

	outIfaceName := strconv.Itoa(physicalPort)
	outIface := r.GetInterface(outIfaceName)
	if outIface == nil || !outIface.IsConnected() {
		return
	}

	// Siapkan VLAN Tag baru (802.1Q)
	var vlanIDPtr *uint16
	if subConfig.VLANID != 0 {
		vID := uint16(subConfig.VLANID)
		vlanIDPtr = &vID
	}

	// Check MTU and fragment if needed
	link := outIface.GetLink()
	mtu := DefaultMTU
	if link != nil {
		mtu = link.GetMTU()
	}

	payloads := [][]byte{payload}
	if len(payload) > mtu && r.OnFragmentIPv4 != nil {
		frags, err := r.OnFragmentIPv4(r.Name, payload, mtu)
		if err != nil {
			fmt.Printf("[L3: FRAG] Router %s fragmentation failed: %v\n", r.Name, err)
			return
		}
		payloads = frags
	}

	targetMAC, exists := r.ARPCache[nextHopIP]
	if exists {
		fmt.Printf("[L3: IPv4] Router %s forwarding packet to %s via interface %d (next hop %s)\n", r.Name, nextHopIP, outSubIfaceID, nextHopIP)
		for _, p := range payloads {
			frame := &layer2.EthernetFrame{
				DestinationMAC: targetMAC,
				SourceMAC:      outIface.MAC,
				EtherType:      layer2.EtherTypeIPv4,
				VLANID:         vlanIDPtr,
				Payload:        p,
			}
			outIface.Send(frame.ToBytes())
		}
		return
	}

	// ARP cache miss — queue all payloads
	fmt.Printf("[L2: ARP] Router %s queueing IP packet for next hop %s (Cache Miss)\n", r.Name, nextHopIP)
	r.PacketQueue[nextHopIP] = append(r.PacketQueue[nextHopIP], payloads...)
	cleanIP := strings.Split(subConfig.IPAddress, "/")[0]
	arpReq := &layer2.ARPMessage{
		Opcode:    layer2.ARPOpcodeRequest,
		SenderMAC: outIface.MAC,
		SenderIP:  cleanIP,
		TargetIP:  nextHopIP,
	}
	frame := &layer2.EthernetFrame{
		DestinationMAC: layer2.BroadcastMAC,
		SourceMAC:      outIface.MAC,
		EtherType:      layer2.EtherTypeARP,
		VLANID:         vlanIDPtr,
		Payload:        arpReq.ToBytes(),
	}
	fmt.Printf("[L2: ARP] Router %s broadcasting ARP Request for %s...\n", r.Name, nextHopIP)
	outIface.Send(frame.ToBytes())
}

func (r *Router) AddACLRule(rule ACLRule) {
	if r.ACLs == nil {
		r.ACLs = make(map[int][]ACLRule)
	}

	rules := r.ACLs[rule.ACLID]
	replaced := false
	for i := range rules {
		if rules[i].Seq == rule.Seq {
			rules[i] = rule
			replaced = true
			break
		}
	}
	if !replaced {
		rules = append(rules, rule)
	}

	sort.Slice(rules, func(i, j int) bool {
		return rules[i].Seq < rules[j].Seq
	})
	r.ACLs[rule.ACLID] = rules
}

func (r *Router) RemoveACLRule(aclID, seq int) bool {
	rules := r.ACLs[aclID]
	for i := range rules {
		if rules[i].Seq == seq {
			r.ACLs[aclID] = append(rules[:i], rules[i+1:]...)
			return true
		}
	}
	return false
}

func (r *Router) ClearACL(aclID int) {
	delete(r.ACLs, aclID)
	for iface, binding := range r.ACLBindings {
		if binding.InACL == aclID {
			binding.InACL = 0
		}
		if binding.OutACL == aclID {
			binding.OutACL = 0
		}
		if binding.InACL == 0 && binding.OutACL == 0 {
			delete(r.ACLBindings, iface)
		} else {
			r.ACLBindings[iface] = binding
		}
	}
}

func (r *Router) ApplyACL(aclID, iface int, direction ACLDirection) error {
	if aclID <= 0 {
		return fmt.Errorf("ACL id must be positive")
	}
	if iface <= 0 {
		return fmt.Errorf("router interface must be positive")
	}
	if _, ok := r.ACLs[aclID]; !ok {
		return fmt.Errorf("ACL %d does not exist", aclID)
	}

	binding := r.ACLBindings[iface]
	switch direction {
	case ACLIn:
		binding.InACL = aclID
	case ACLOut:
		binding.OutACL = aclID
	default:
		return fmt.Errorf("invalid ACL direction %q", direction)
	}
	r.ACLBindings[iface] = binding
	return nil
}

func (r *Router) UnapplyACL(iface int, direction ACLDirection) error {
	binding := r.ACLBindings[iface]
	switch direction {
	case ACLIn:
		binding.InACL = 0
	case ACLOut:
		binding.OutACL = 0
	default:
		return fmt.Errorf("invalid ACL direction %q", direction)
	}

	if binding.InACL == 0 && binding.OutACL == 0 {
		delete(r.ACLBindings, iface)
	} else {
		r.ACLBindings[iface] = binding
	}
	return nil
}
