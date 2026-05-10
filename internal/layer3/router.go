package layer3

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"magi-system/internal/core"
	"magi-system/internal/layer2"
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

	result, err := routePacket(router, packet, frame.VLANID)
	event.Result = result
	event.Err = err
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

	outPort := conf.Port
	if outPort == 0 {
		outPort = port
	}
	return core.Route{
		Destination: formatCIDR(ip&prefixMask(prefixLen), prefixLen),
		Interface:   outPort,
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
