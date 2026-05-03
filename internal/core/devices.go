package core

import (
	"fmt"
	"strconv"
	"magi-system/internal/layer2"
)

type Host struct {
	*Node
	IPAddress string
	DefaultGateway string
	ARPCache map[string]string
	PacketQueue map[string][][]byte
}

func NewHost(name string) *Host {
	h := &Host{
		Node: NewNode(name, NodeTypeHost),
		ARPCache: make(map[string]string),
		PacketQueue: make(map[string][][]byte),
	}
	h.Node.Device = h
	return h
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

func (s *Switch) getPortVLAN(portName string) int {
	portNum, err := strconv.Atoi(portName)
	if err != nil {
		return 1
	}
	for _, v := range s.VLANs {
		if v.Port == portNum {
			return v.VLANID
		}
	}
	return 1
}

func (s *Switch) HandleReceive(iface *Interface, data []byte) {
	// 1. Bongkar paket menjadi Ethernet Frame
	frame, err := layer2.EthernetFrameFromBytes(data)
	if err != nil {
		return
	}

	portName := iface.Name
	vlanID := s.getPortVLAN(portName)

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
		fmt.Printf("[MAGI L2] Switch %s Flooding frame dari Port %s (VLAN %d)\n", s.Name, portName, vlanID)
		
		for _, otherIface := range s.Interfaces() {
			if otherIface.Name != portName && s.getPortVLAN(otherIface.Name) == vlanID {
				otherIface.Send(data)
			}
		}
	} else {
		// FORWARDING: Kirim hanya ke port spesifik
		fmt.Printf("[MAGI L2] Switch %s Forwarding frame dari Port %s ke Port %s (VLAN %d)\n", s.Name, portName, targetPort, vlanID)
		
		if targetIface := s.GetInterface(targetPort); targetIface != nil {
			targetIface.Send(data)
		}
	}
}

type Route struct {
	Destination string
	NextHop string
	Interface int
}

type RouterIfaceConfig struct {
	Port int
	IPAddress string
}

type Router struct {
	*Node
	RouterInterfaces map[int]RouterIfaceConfig
	RoutingTable []Route
}

func NewRouter(name string) *Router {
	r := &Router{
		Node: NewNode(name, NodeTypeRouter),
		RouterInterfaces: make(map[int]RouterIfaceConfig),
	}
	r.Node.Device = r
	return r
}