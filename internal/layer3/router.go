package layer3

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"magi-system/internal/core"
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
	OutInterface int
	NextHopIP    string
	Packet       *IPPacket
	Route        core.Route
}

type routeCandidate struct {
	route     core.Route
	network   uint32
	mask      uint32
	prefixLen int
}

func RoutePacket(router *core.Router, packet *IPPacket) (*RouteResult, error) {
	if router == nil {
		return nil, ErrNilRouter
	}
	if packet == nil {
		return nil, ErrNilIPPacket
	}
	if !ValidateChecksum(packet) {
		return nil, ErrInvalidIPv4Checksum
	}
	if packet.TTL <= 1 {
		return nil, ErrTTLExpired
	}

	packet.TTL--
	packet.RecomputeChecksum()

	route, err := LookupRoute(router, packet.DestIP)
	if err != nil {
		return nil, err
	}
	if route.Interface <= 0 {
		return nil, fmt.Errorf("%w: output interface must be positive", ErrInvalidRoute)
	}

	nextHop := route.NextHop
	if nextHop == "" {
		nextHop = packet.DestIP
	}
	if _, err := parseIPv4(nextHop); err != nil {
		return nil, fmt.Errorf("%w: next hop %q: %v", ErrInvalidRoute, nextHop, err)
	}

	return &RouteResult{
		OutInterface: route.Interface,
		NextHopIP:    nextHop,
		Packet:       packet,
		Route:        route,
	}, nil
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
