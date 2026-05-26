package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"magi-system/internal/core"
	"magi-system/internal/layer3"
)

type TopologyFile struct {
	Hosts    []HostConfig   `json:"hosts"`
	Switches []SwitchConfig `json:"switches"`
	Routers  []RouterConfig `json:"routers"`
	Links    []LinkConfig   `json:"links"`
}

type HostConfig struct {
	Name           string `json:"name"`
	IPAddress      string `json:"ip_address,omitempty"`
	DefaultGateway string `json:"default_gateway,omitempty"`
}

type SwitchConfig struct {
	Name     string       `json:"name"`
	NumPorts int          `json:"num_ports,omitempty"`
	VLANs    []VLANConfig `json:"vlans,omitempty"`
}

type VLANConfig struct {
	Port   int    `json:"port"`
	Mode   string `json:"mode"`
	VLANID int    `json:"vlan_id,omitempty"`
}

type RouterConfig struct {
	Name         string            `json:"name"`
	Interfaces   []RouterIfaceCfg  `json:"interfaces,omitempty"`
	RoutingTable []RoutingEntryCfg `json:"routing_table,omitempty"`
}

type RouterIfaceCfg struct {
	ID        int    `json:"id"`
	Port      int    `json:"port"`
	VLANID    int    `json:"vlan_id"`
	IPAddress string `json:"ip_address,omitempty"`
}

type RoutingEntryCfg struct {
	Destination string `json:"destination"`
	NextHop     string `json:"next_hop"`
	Interface   int    `json:"interface"`
}

type LinkConfig struct {
	Endpoints [2]string `json:"endpoints"`
	Delay     int       `json:"delay"`
	MTU       int       `json:"mtu,omitempty"`
}

type Topology struct {
	nodes map[string]*core.Node
	links []*core.Link
}

func NewTopology() *Topology {
	return &Topology{
		nodes: make(map[string]*core.Node),
	}
}

func (t *Topology) AddNode(n *core.Node) error {
	if _, exists := t.nodes[n.Name]; exists {
		return fmt.Errorf("node '%s' already exists", n.Name)
	}
	t.nodes[n.Name] = n
	return nil
}

func (t *Topology) GetNode(name string) *core.Node {
	return t.nodes[name]
}

func (t *Topology) RemoveNode(name string) error {
	n, ok := t.nodes[name]
	if !ok {
		return fmt.Errorf("node '%s' not found", name)
	}
	for _, iface := range n.Interfaces() {
		if iface.IsConnected() {
			l := iface.GetLink()
			t.removeLink(l)
			l.Disconnect()
		}
	}
	delete(t.nodes, name)
	return nil
}

func (t *Topology) Nodes() []*core.Node {
	names := make([]string, 0, len(t.nodes))
	for name := range t.nodes {
		names = append(names, name)
	}
	sortStrings(names)
	out := make([]*core.Node, 0, len(names))
	for _, name := range names {
		out = append(out, t.nodes[name])
	}
	return out
}

func (t *Topology) NodeCount() int {
	return len(t.nodes)
}

func (t *Topology) Connect(endpointA, endpointB string, delayMs int) (*core.Link, error) {
	return t.ConnectWithMTU(endpointA, endpointB, delayMs, 0)
}

func (t *Topology) ConnectWithMTU(endpointA, endpointB string, delayMs, mtu int) (*core.Link, error) {
	ifaceA, err := t.resolveOrCreateInterface(endpointA)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s: %w", endpointA, err)
	}
	ifaceB, err := t.resolveOrCreateInterface(endpointB)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s: %w", endpointB, err)
	}
	link, err := core.NewLinkWithMTU(ifaceA, ifaceB, delayMs, mtu)
	if err != nil {
		return nil, err
	}
	t.links = append(t.links, link)
	return link, nil
}

func (t *Topology) Disconnect(endpointA, endpointB string) error {
	ifaceA, err := t.resolveInterface(endpointA)
	if err != nil {
		return err
	}
	ifaceB, err := t.resolveInterface(endpointB)
	if err != nil {
		return err
	}
	link := ifaceA.GetLink()
	if link == nil {
		return fmt.Errorf("interface %s is not connected", endpointA)
	}
	if link.EndpointA != ifaceB && link.EndpointB != ifaceB {
		return fmt.Errorf("%s and %s are not connected to each other", endpointA, endpointB)
	}
	t.removeLink(link)
	link.Disconnect()
	return nil
}

func (t *Topology) Links() []*core.Link { return t.links }

func (t *Topology) removeLink(target *core.Link) {
	filtered := make([]*core.Link, 0, len(t.links))
	for _, l := range t.links {
		if l != target {
			filtered = append(filtered, l)
		}
	}
	t.links = filtered
}

func (t *Topology) resolveInterface(endpoint string) (*core.Interface, error) {
	nodeName, portName, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	n := t.GetNode(nodeName)
	if n == nil {
		return nil, fmt.Errorf("node '%s' not found", nodeName)
	}
	iface := n.GetInterface(portName)
	if iface == nil {
		return nil, fmt.Errorf("node '%s' has no interface '%s'", nodeName, portName)
	}
	return iface, nil
}

func (t *Topology) resolveOrCreateInterface(endpoint string) (*core.Interface, error) {
	nodeName, portName, autoPort, err := parseEndpointWithAuto(endpoint)
	if err != nil {
		return nil, err
	}

	n := t.GetNode(nodeName)
	if n == nil {
		return nil, fmt.Errorf("node '%s' not found", nodeName)
	}

	if autoPort {
		portName, err = t.nextPortNameForNode(n)
		if err != nil {
			return nil, err
		}
	} else {
		if err := validateSwitchEndpointPort(n, portName); err != nil {
			return nil, err
		}

		if iface := n.GetInterface(portName); iface != nil {
			return iface, nil
		}
	}

	return n.AddInterface(portName)
}

func (t *Topology) nextPortNameForNode(n *core.Node) (string, error) {
	sw, ok := n.Device.(*core.Switch)
	if !ok || sw.NumPorts <= 0 {
		return n.NextPortName(), nil
	}

	for port := 1; port <= sw.NumPorts; port++ {
		portName := strconv.Itoa(port)
		if n.GetInterface(portName) == nil {
			return portName, nil
		}
	}

	return "", fmt.Errorf("switch %s has no available ports (num_ports=%d)", n.Name, sw.NumPorts)
}

func validateSwitchEndpointPort(n *core.Node, portName string) error {
	sw, ok := n.Device.(*core.Switch)
	if !ok {
		return nil
	}

	port, err := strconv.Atoi(portName)
	if err != nil || port <= 0 {
		return fmt.Errorf("switch %s port '%s' must be a positive integer", n.Name, portName)
	}

	if sw.NumPorts > 0 && port > sw.NumPorts {
		return fmt.Errorf("switch %s port %d exceeds num_ports %d", n.Name, port, sw.NumPorts)
	}

	return nil
}

func parseEndpoint(endpoint string) (nodeName, portName string, err error) {
	parts := strings.SplitN(endpoint, ":", 2)
	switch len(parts) {
	case 1:
		if parts[0] == "" {
			return "", "", fmt.Errorf("invalid endpoint '%s'", endpoint)
		}
		return parts[0], "1", nil
	case 2:
		if parts[0] == "" || parts[1] == "" {
			return "", "", fmt.Errorf("invalid endpoint '%s'", endpoint)
		}
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("invalid endpoint '%s'", endpoint)
}

func parseEndpointWithAuto(endpoint string) (nodeName, portName string, autoPort bool, err error) {
	parts := strings.SplitN(endpoint, ":", 2)
	switch len(parts) {
	case 1:
		if parts[0] == "" {
			return "", "", false, fmt.Errorf("invalid endpoint '%s'", endpoint)
		}
		return parts[0], "", true, nil
	case 2:
		if parts[0] == "" || parts[1] == "" {
			return "", "", false, fmt.Errorf("invalid endpoint '%s'", endpoint)
		}
		return parts[0], parts[1], false, nil
	}
	return "", "", false, fmt.Errorf("invalid endpoint '%s'", endpoint)
}

func (t *Topology) Save(path string) error {
	tf := &TopologyFile{}

	for _, n := range t.Nodes() {

		switch n.Type {
		case core.NodeTypeHost:
			hc := HostConfig{Name: n.Name}
			if h, ok := n.Device.(*core.Host); ok {
				hc.IPAddress = h.IPAddress
				hc.DefaultGateway = h.DefaultGateway
			}
			tf.Hosts = append(tf.Hosts, hc)

		case core.NodeTypeSwitch:
			sc := SwitchConfig{Name: n.Name}
			if s, ok := n.Device.(*core.Switch); ok {
				sc.NumPorts = s.NumPorts
				for _, v := range s.VLANs {
					sc.VLANs = append(sc.VLANs, VLANConfig{Port: v.Port, Mode: v.Mode, VLANID: v.VLANID})
				}
			}
			tf.Switches = append(tf.Switches, sc)

		case core.NodeTypeRouter:
			rc := RouterConfig{Name: n.Name}
			if r, ok := n.Device.(*core.Router); ok {
				for id, conf := range r.RouterInterfaces {
					ri := RouterIfaceCfg{
						ID:        id,
						Port:      conf.Port,
						VLANID:    conf.VLANID,
						IPAddress: conf.IPAddress,
					}
					rc.Interfaces = append(rc.Interfaces, ri)
				}

				for _, rt := range r.RoutingTable {
					if rt.Source == core.RouteSourceRIP {
						continue
					}

					rc.RoutingTable = append(rc.RoutingTable, RoutingEntryCfg{
						Destination: rt.Destination,
						NextHop:     rt.NextHop,
						Interface:   rt.Interface,
					})
				}
			}
			tf.Routers = append(tf.Routers, rc)
		}
	}

	for _, link := range t.links {
		if link.EndpointA == nil || link.EndpointB == nil {
			continue
		}
		lc := LinkConfig{
			Endpoints: [2]string{link.EndpointA.FullName(), link.EndpointB.FullName()},
			Delay:     link.DelayMs,
		}
		if link.MTU != 0 && link.MTU != core.DefaultMTU {
			lc.MTU = link.MTU
		}
		tf.Links = append(tf.Links, lc)
	}

	data, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return fmt.Errorf("serialise topology: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}

func (t *Topology) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var tf TopologyFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}

	t.nodes = make(map[string]*core.Node)
	t.links = nil

	for _, cfg := range tf.Hosts {
		h := core.NewHost(cfg.Name)
		h.IPAddress = cfg.IPAddress
		h.DefaultGateway = cfg.DefaultGateway
		if err := t.AddNode(h.Node); err != nil {
			return err
		}
		layer3.AttachHostHooks(h)
		layer3.AttachFragmentHooks(h)
		layer3.AttachTCPHostHooks(h)
	}

	for _, cfg := range tf.Switches {
		s := core.NewSwitch(cfg.Name)
		s.NumPorts = cfg.NumPorts
		for _, v := range cfg.VLANs {
			s.VLANs = append(s.VLANs, core.VLAN{Port: v.Port, Mode: v.Mode, VLANID: v.VLANID})
		}

		if err := s.ValidateConfig(); err != nil {
			return fmt.Errorf("switch %s config: %w", cfg.Name, err)
		}

		if err := t.AddNode(s.Node); err != nil {
			return err
		}
	}

	for _, cfg := range tf.Routers {
		r := core.NewRouter(cfg.Name)
		for _, ifcfg := range cfg.Interfaces {
			portName := fmt.Sprintf("%d", ifcfg.Port)
			if r.GetInterface(portName) == nil {
				if _, err := r.AddInterface(portName); err != nil {
					return fmt.Errorf("router %s iface %s: %w", cfg.Name, portName, err)
				}
			}
			logicalID := ifcfg.ID
			if logicalID == 0 {
				logicalID = ifcfg.Port
			}

			r.RouterInterfaces[logicalID] = core.RouterIfaceConfig{
				Port:      ifcfg.Port,
				VLANID:    ifcfg.VLANID,
				IPAddress: ifcfg.IPAddress,
			}
		}
		for _, rt := range cfg.RoutingTable {
			r.RoutingTable = append(r.RoutingTable, core.Route{
				Destination: rt.Destination,
				NextHop:     rt.NextHop,
				Interface:   rt.Interface,
				Metric:      1,
				Source:      core.RouteSourceStatic,
			})
		}
		if err := t.AddNode(r.Node); err != nil {
			return err
		}
		AttachDefaultRouterHooks(r)
		layer3.AttachRouterFragmentHooks(r)
	}

	for i, lcfg := range tf.Links {
		ifaceA, err := t.resolveOrCreateInterface(lcfg.Endpoints[0])
		if err != nil {
			return fmt.Errorf("link[%d] endpoint A: %w", i, err)
		}
		ifaceB, err := t.resolveOrCreateInterface(lcfg.Endpoints[1])
		if err != nil {
			return fmt.Errorf("link[%d] endpoint B: %w", i, err)
		}
		link, err := core.NewLinkWithMTU(ifaceA, ifaceB, lcfg.Delay, lcfg.MTU)
		if err != nil {
			return fmt.Errorf("link[%d]: %w", i, err)
		}
		t.links = append(t.links, link)
	}
	return nil
}

func AttachDefaultRouterHooks(r *core.Router) {
	layer3.AttachRouterHooks(r, layer3.RouterHooks{
		OnForward: func(event layer3.RouterHookEvent) {
			// Post-routing SNAT: translate src IP/port for traffic leaving via the outside interface.
			if event.Router.NATTable != nil &&
				event.Result.OutInterface == event.Router.NATTable.OutsideIfaceID {
				layer3.ApplySNAT(event.Router.NATTable, event.Result.Packet)
			}
			event.Router.ForwardIPPacket(
				event.Result.OutInterface,
				event.Result.NextHopIP,
				event.Result.Packet.ToBytes(),
			)
		},
		OnTTLExpired: func(event layer3.RouterHookEvent) {
			handleICMPError(event, "TTL")
		},
		OnNoRoute: func(event layer3.RouterHookEvent) {
			handleICMPError(event, "NOROUTE")
		},
	})
}

func sortStrings(ss []string) {
	for i := 1; i < len(ss); i++ {
		for j := i; j > 0 && ss[j] < ss[j-1]; j-- {
			ss[j], ss[j-1] = ss[j-1], ss[j]
		}
	}
}

func handleICMPError(event layer3.RouterHookEvent, errType string) {
	portNum, _ := strconv.Atoi(event.InInterface.Name)
	incomingVLAN := 0
	if event.EthernetFrame.VLANID != nil {
		incomingVLAN = int(*event.EthernetFrame.VLANID)
	}

	// 1. Cari IP Router di interface dan VLAN tempat paket masuk sebagai Source IP balasan
	var routerIP string
	for _, config := range event.Router.RouterInterfaces {
		confPort := config.Port
		if confPort == 0 {
			confPort = portNum
		}

		if confPort == portNum && config.VLANID == incomingVLAN {
			routerIP = strings.Split(config.IPAddress, "/")[0]
			break
		}
	}

	if routerIP == "" {
		return
	}

	ipBytes := event.Packet.ToBytes()
	hdrLen := event.Packet.HeaderLen()
	origHeader := ipBytes[:hdrLen]
	origPayload := ipBytes[hdrLen:]

	// 2. Aturan RFC: Jangan membalas pesan yang sudah berupa ICMP Error
	if event.Packet.Protocol == layer3.ProtocolICMP && len(origPayload) > 0 {
		icmpType := origPayload[0]
		if icmpType == layer3.ICMPTypeDestinationUnreachable || icmpType == layer3.ICMPTypeTimeExceeded {
			return
		}
	}

	// 3. Bangun objek ICMP berdasarkan tipe error
	var icmpMsg *layer3.ICMPMessage
	if errType == "TTL" {
		icmpMsg = layer3.NewICMPTimeExceeded(origHeader, origPayload)
		fmt.Printf("[L3: ICMP] Router %s dropped packet: TTL expired, sending Time Exceeded to %s\n", event.Router.Name, event.Packet.SourceIP)
	} else if errType == "NOROUTE" {
		icmpMsg = layer3.NewICMPUnreachable(origHeader, origPayload)
		fmt.Printf("[L3: ICMP] Router %s dropped packet: no route to %s, sending Destination Unreachable to %s\n", event.Router.Name, event.Packet.DestIP, event.Packet.SourceIP)
	}

	// 4. Bungkus menjadi IP Packet baru
	errPacket, err := layer3.NewIPPacket(
		routerIP,              // Source: IP Router
		event.Packet.SourceIP, // Dest: Pemilik paket asli
		layer3.ProtocolICMP,
		layer3.DefaultTTL,
		icmpMsg.ToBytes(),
	)
	if err != nil {
		return
	}

	// 5. Rute paket balasan kembali ke asal
	route, err := layer3.LookupRoute(event.Router, errPacket.DestIP)
	if err != nil {
		return
	}

	nextHop := route.NextHop
	if nextHop == "" {
		nextHop = errPacket.DestIP
	}

	event.Router.ForwardIPPacket(route.Interface, nextHop, errPacket.ToBytes())
}
