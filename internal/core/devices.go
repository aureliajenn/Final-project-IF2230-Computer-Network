package core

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
}

func NewSwitch(name string) *Switch {
	s := &Switch{Node: NewNode(name, NodeTypeSwitch)}
	s.Node.Device = s
	return s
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