package layer3

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"encoding/binary"

	"magi-system/internal/core"
	"magi-system/internal/layer2"
	"magi-system/internal/layer4"
)

var (
	ErrNilRouter           = errors.New("nil router")
	ErrNilIPPacket         = errors.New("nil IPv4 packet")
	ErrInvalidIPv4Address  = errors.New("invalid IPv4 address")
	ErrInvalidCIDR         = errors.New("invalid CIDR")
	ErrInvalidRoute        = errors.New("invalid route")
	ErrInvalidIPv4Checksum = errors.New("invalid IPv4 checksum")
	ErrTTLExpired          = errors.New("ttl expired")
	ErrNoRoute             = errors.New("no route to destination")
)

type RouteResult struct {
	Packet             *IPPacket
	Route              core.Route
	OutInterface       int
	NextHopIP          string
	TTLBefore          uint8
	TTLAfter           uint8
	VLANID             *uint16
	OutInterfaceConfig *core.RouterIfaceConfig
}

type RouterHookEvent struct {
	Router        *core.Router
	InInterface   *core.Interface
	EthernetFrame *layer2.EthernetFrame
	Packet        *IPPacket
	Result        *RouteResult
	Err           error
	RawFrame      []byte
}

type RouterHooks struct {
	OnTTLExpired      func(RouterHookEvent)
	OnNoRoute         func(RouterHookEvent)
	OnInvalidChecksum func(RouterHookEvent)
	OnForward         func(RouterHookEvent)
}

type routeCandidate struct {
	route     core.Route
	network   uint32
	mask      uint32
	prefixLen int
}

func RoutePacket(router *core.Router, packet *IPPacket) (*RouteResult, error) {
	return routePacket(router, packet, nil)
}

func RoutePacketWithHooks(router *core.Router, packet *IPPacket, hooks RouterHooks) (*RouteResult, error) {
	result, err := routePacket(router, packet, nil)
	dispatchRouteHook(hooks, RouterHookEvent{
		Router: router,
		Packet: packet,
		Result: result,
		Err:    err,
	})
	return result, err
}

func AttachRouterHooks(router *core.Router, hooks RouterHooks) {
	if router == nil {
		return
	}
	router.ReceiveHandler = func(iface *core.Interface, raw []byte) {
		_ = HandleRouterReceive(router, iface, raw, hooks)
	}
}

func HandleRouterReceive(router *core.Router, iface *core.Interface, raw []byte, hooks RouterHooks) error {
	if router == nil {
		return ErrNilRouter
	}

	frame, err := layer2.EthernetFrameFromBytes(raw)
	if err != nil {
		return err
	}
	if frame.EtherType != layer2.EtherTypeIPv4 {
		return nil
	}

	packet, err := FromBytes(frame.Payload)
	event := RouterHookEvent{
		Router:        router,
		InInterface:   iface,
		EthernetFrame: frame,
		Packet:        packet,
		RawFrame:      append([]byte(nil), raw...),
		Err:           err,
	}
	if err != nil {
		return err
	}

	// Pre-routing DNAT: translate dst IP/port for return traffic arriving on the outside interface.
	// Must happen before RouterOwnsIP so the packet is re-routed to the private host, not handled locally.
	if router.NATTable != nil {
		inLogicalIface := routerLogicalInterfaceForFrame(router, iface, frame)
		if inLogicalIface == router.NATTable.OutsideIfaceID {
			ApplyDNAT(router.NATTable, packet)
		}
	}

	if routerIP, ok := RouterOwnsIP(router, packet.DestIP); ok {
		return handleRouterLocalPacket(router, packet, routerIP)
	}

	inACLInterface := routerLogicalInterfaceForFrame(router, iface, frame)
	if !EvaluateRouterACL(router, inACLInterface, core.ACLIn, packet) {
		return nil
	}

	result, err := routePacket(router, packet, frame.VLANID)
	event.Result = result
	event.Err = err

	if err == nil && result != nil {
		if !EvaluateRouterACL(router, result.OutInterface, core.ACLOut, packet) {
			return nil
		}
	}

	dispatchRouteHook(hooks, event)
	return err
}

func routePacket(router *core.Router, packet *IPPacket, vlanID *uint16) (*RouteResult, error) {
	if router == nil {
		return nil, ErrNilRouter
	}
	if packet == nil {
		return nil, ErrNilIPPacket
	}

	result := &RouteResult{
		Packet:    packet,
		TTLBefore: packet.TTL,
		TTLAfter:  packet.TTL,
		VLANID:    cloneVLANID(vlanID),
	}

	if !ValidateChecksum(packet) {
		return result, ErrInvalidIPv4Checksum
	}
	if packet.TTL <= 1 {
		return result, ErrTTLExpired
	}

	packet.TTL--
	packet.RecomputeChecksum()
	result.TTLAfter = packet.TTL

	route, err := LookupRoute(router, packet.DestIP)
	if err != nil {
		return result, err
	}
	if route.Interface <= 0 {
		return result, fmt.Errorf("%w: output interface must be positive", ErrInvalidRoute)
	}

	nextHop := route.NextHop
	if nextHop == "" {
		nextHop = packet.DestIP
	}
	if _, err := parseIPv4(nextHop); err != nil {
		return result, fmt.Errorf("%w: next hop %q: %v", ErrInvalidRoute, nextHop, err)
	}

	result.Route = route
	result.OutInterface = route.Interface
	result.NextHopIP = nextHop
	result.OutInterfaceConfig = routerInterfaceConfig(router, route.Interface)
	return result, nil
}

func dispatchRouteHook(hooks RouterHooks, event RouterHookEvent) {
	switch {
	case event.Err == nil:
		if hooks.OnForward != nil {
			hooks.OnForward(event)
		}
	case errors.Is(event.Err, ErrTTLExpired):
		if hooks.OnTTLExpired != nil {
			hooks.OnTTLExpired(event)
		}
	case errors.Is(event.Err, ErrNoRoute):
		if hooks.OnNoRoute != nil {
			hooks.OnNoRoute(event)
		}
	case errors.Is(event.Err, ErrInvalidIPv4Checksum):
		if hooks.OnInvalidChecksum != nil {
			hooks.OnInvalidChecksum(event)
		}
	}
}

func routerInterfaceConfig(router *core.Router, port int) *core.RouterIfaceConfig {
	conf, ok := router.RouterInterfaces[port]
	if !ok {
		return nil
	}
	return &conf
}

func cloneVLANID(vlanID *uint16) *uint16 {
	if vlanID == nil {
		return nil
	}
	cloned := *vlanID
	return &cloned
}

func LookupRoute(router *core.Router, destIP string) (core.Route, error) {
	if router == nil {
		return core.Route{}, ErrNilRouter
	}

	dest, err := parseIPv4(destIP)
	if err != nil {
		return core.Route{}, err
	}

	candidates, err := routeCandidates(router)
	if err != nil {
		return core.Route{}, err
	}

	var best core.Route
	bestPrefix := -1
	for _, candidate := range candidates {
		if dest&candidate.mask == candidate.network && candidate.prefixLen > bestPrefix {
			best = candidate.route
			bestPrefix = candidate.prefixLen
		}
	}
	if bestPrefix == -1 {
		return core.Route{}, ErrNoRoute
	}
	return best, nil
}

func routeCandidates(router *core.Router) ([]routeCandidate, error) {
	candidates := make([]routeCandidate, 0, len(router.RoutingTable)+len(router.RouterInterfaces))

	for _, route := range router.RoutingTable {
		candidate, err := newRouteCandidate(route)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, candidate)
	}

	ports := make([]int, 0, len(router.RouterInterfaces))
	for port := range router.RouterInterfaces {
		ports = append(ports, port)
	}
	sort.Ints(ports)

	for _, port := range ports {
		conf := router.RouterInterfaces[port]
		if conf.IPAddress == "" {
			continue
		}
		route, err := connectedRoute(port, conf)
		if err != nil {
			return nil, err
		}
		candidate, err := newRouteCandidate(route)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, candidate)
	}

	return candidates, nil
}

func newRouteCandidate(route core.Route) (routeCandidate, error) {
	if route.Interface <= 0 {
		return routeCandidate{}, fmt.Errorf("%w: output interface must be positive", ErrInvalidRoute)
	}

	network, prefixLen, err := parseCIDR(route.Destination)
	if err != nil {
		return routeCandidate{}, fmt.Errorf("%w: destination %q: %v", ErrInvalidRoute, route.Destination, err)
	}
	if route.NextHop != "" {
		if _, err := parseIPv4(route.NextHop); err != nil {
			return routeCandidate{}, fmt.Errorf("%w: next hop %q: %v", ErrInvalidRoute, route.NextHop, err)
		}
	}

	mask := prefixMask(prefixLen)
	return routeCandidate{
		route:     route,
		network:   network & mask,
		mask:      mask,
		prefixLen: prefixLen,
	}, nil
}

func connectedRoute(port int, conf core.RouterIfaceConfig) (core.Route, error) {
	ip, prefixLen, err := parseCIDR(conf.IPAddress)
	if err != nil {
		return core.Route{}, fmt.Errorf("%w: interface %d address %q: %v", ErrInvalidRoute, port, conf.IPAddress, err)
	}

	return core.Route{
		Destination: formatCIDR(ip&prefixMask(prefixLen), prefixLen),
		Interface:   port,
	}, nil
}

func parseCIDR(cidr string) (uint32, int, error) {
	ipPart, prefixPart, ok := strings.Cut(strings.TrimSpace(cidr), "/")
	if !ok || ipPart == "" || prefixPart == "" {
		return 0, 0, ErrInvalidCIDR
	}

	ip, err := parseIPv4(ipPart)
	if err != nil {
		return 0, 0, err
	}

	prefixLen, err := strconv.Atoi(prefixPart)
	if err != nil || prefixLen < 0 || prefixLen > 32 {
		return 0, 0, ErrInvalidCIDR
	}
	return ip, prefixLen, nil
}

func parseIPv4(ip string) (uint32, error) {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) != 4 {
		return 0, ErrInvalidIPv4Address
	}

	var out uint32
	for _, part := range parts {
		if part == "" {
			return 0, ErrInvalidIPv4Address
		}
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || value > 255 {
			return 0, ErrInvalidIPv4Address
		}
		out = (out << 8) | uint32(value)
	}
	return out, nil
}

func prefixMask(prefixLen int) uint32 {
	if prefixLen == 0 {
		return 0
	}
	return ^uint32(0) << (32 - prefixLen)
}

func formatCIDR(ip uint32, prefixLen int) string {
	return fmt.Sprintf("%d.%d.%d.%d/%d",
		byte(ip>>24),
		byte(ip>>16),
		byte(ip>>8),
		byte(ip),
		prefixLen,
	)
}

func RouterOwnsIP(router *core.Router, destIP string) (string, bool) {
	if router == nil {
		return "", false
	}

	for _, conf := range router.RouterInterfaces {
		cleanIP := strings.Split(conf.IPAddress, "/")[0]
		if cleanIP == destIP {
			return cleanIP, true
		}
	}

	return "", false
}

func handleRouterLocalPacket(router *core.Router, packet *IPPacket, routerIP string) error {
	if !ValidateChecksum(packet) {
		return ErrInvalidIPv4Checksum
	}

	if packet.Protocol != ProtocolICMP {
		return nil
	}

	icmpMsg := &ICMPMessage{}
	if err := icmpMsg.FromBytes(packet.Payload); err != nil {
		return err
	}

	if icmpMsg.Type != ICMPTypeEchoRequest {
		return nil
	}

	if len(icmpMsg.Payload) < 4 {
		return nil
	}

	identifier := binary.BigEndian.Uint16(icmpMsg.Payload[0:2])
	seq := binary.BigEndian.Uint16(icmpMsg.Payload[2:4])
	data := icmpMsg.Payload[4:]

	fmt.Printf("[L3: ICMP] Router %s received Echo Request for %s, replying to %s\n", router.Name, routerIP, packet.SourceIP)

	reply := NewICMPEchoReply(identifier, seq, data)
	replyIP, err := NewIPPacket(
		routerIP,
		packet.SourceIP,
		ProtocolICMP,
		DefaultTTL,
		reply.ToBytes(),
	)
	if err != nil {
		return err
	}

	route, err := LookupRoute(router, replyIP.DestIP)
	if err != nil {
		return err
	}

	nextHop := route.NextHop
	if nextHop == "" {
		nextHop = replyIP.DestIP
	}

	router.ForwardIPPacket(route.Interface, nextHop, replyIP.ToBytes())
	return nil
}

func routerLogicalInterfaceForFrame(router *core.Router, iface *core.Interface, frame *layer2.EthernetFrame) int {
	physicalPort, _ := strconv.Atoi(iface.Name)

	vlanID := 0
	if frame.VLANID != nil {
		vlanID = int(*frame.VLANID)
	}

	for id, conf := range router.RouterInterfaces {
		port := conf.Port
		if port == 0 {
			port = id
		}
		if port == physicalPort && conf.VLANID == vlanID {
			return id
		}
	}

	return physicalPort
}

func EvaluateRouterACL(router *core.Router, ifaceID int, direction core.ACLDirection, packet *IPPacket) bool {
	if router == nil || packet == nil || router.ACLBindings == nil {
		return true
	}

	binding, ok := router.ACLBindings[ifaceID]
	if !ok {
		return true
	}

	aclID := 0
	if direction == core.ACLIn {
		aclID = binding.InACL
	} else {
		aclID = binding.OutACL
	}
	if aclID == 0 {
		return true
	}

	rules := router.ACLs[aclID]
	srcLabel, dstLabel := aclPacketEndpointLabels(packet)

	for _, rule := range rules {
		if aclRuleMatches(rule, packet) {
			permitted := rule.Action == core.ACLPermit
			fmt.Printf("[ACL] %s interface %d %s: %s %s %s -> %s by ACL %d seq %d\n",
				router.Name, ifaceID, direction, rule.Action,
				aclProtocolLabel(packet.Protocol), srcLabel, dstLabel, aclID, rule.Seq)
			return permitted
		}
	}

	fmt.Printf("[ACL] %s interface %d %s: implicit deny %s %s -> %s by ACL %d\n",
		router.Name, ifaceID, direction, aclProtocolLabel(packet.Protocol), srcLabel, dstLabel, aclID)
	return false
}

func aclRuleMatches(rule core.ACLRule, packet *IPPacket) bool {
	if !aclCIDRMatches(rule.SrcCIDR, packet.SourceIP) {
		return false
	}
	if !aclCIDRMatches(rule.DstCIDR, packet.DestIP) {
		return false
	}

	proto := strings.ToLower(rule.Protocol)
	if proto == "" {
		proto = "any"
	}
	if proto != "any" && proto != aclProtocolLabel(packet.Protocol) {
		return false
	}

	if rule.SourcePort != nil || rule.DestPort != nil {
		srcPort, dstPort, ok := aclPacketPorts(packet)
		if !ok {
			return false
		}
		if rule.SourcePort != nil && srcPort != *rule.SourcePort {
			return false
		}
		if rule.DestPort != nil && dstPort != *rule.DestPort {
			return false
		}
	}

	return true
}

func aclCIDRMatches(cidr, ip string) bool {
	cidr = strings.TrimSpace(strings.ToLower(cidr))
	if cidr == "" || cidr == "any" {
		return true
	}

	target, err := parseIPv4(ip)
	if err != nil {
		return false
	}

	network, prefixLen, err := parseCIDR(cidr)
	if err != nil {
		return false
	}

	mask := prefixMask(prefixLen)
	return target&mask == network&mask
}

func aclProtocolLabel(protocol uint8) string {
	switch protocol {
	case ProtocolICMP:
		return "icmp"
	case ProtocolTCP:
		return "tcp"
	case ProtocolUDP:
		return "udp"
	default:
		return fmt.Sprintf("proto-%d", protocol)
	}
}

func aclPacketPorts(packet *IPPacket) (uint16, uint16, bool) {
	switch packet.Protocol {
	case ProtocolTCP:
		seg := &layer4.TCPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return 0, 0, false
		}
		return seg.SourcePort, seg.DestinationPort, true
	case ProtocolUDP:
		seg := &layer4.UDPSegment{}
		if err := seg.FromBytes(packet.Payload); err != nil {
			return 0, 0, false
		}
		return seg.SourcePort, seg.DestinationPort, true
	default:
		return 0, 0, false
	}
}

func aclPacketEndpointLabels(packet *IPPacket) (string, string) {
	src := packet.SourceIP
	dst := packet.DestIP

	if srcPort, dstPort, ok := aclPacketPorts(packet); ok {
		src = fmt.Sprintf("%s:%d", src, srcPort)
		dst = fmt.Sprintf("%s:%d", dst, dstPort)
	}
	return src, dst
}