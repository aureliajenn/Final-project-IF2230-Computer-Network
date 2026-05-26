package config

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"magi-system/internal/core"
)

// Alur RIP:
// 1. Router yang RIPEnabled dikumpulkan sebagai kumpulan RIP
// 2. Setiap router membuat vector awal dari connected network pada interface aktif
// 3. Topology membaca link router ke router yang valid sebagai adjacency
// 4. Tiap round, router iklankan vector ke tetangga dan memilih metric terkecil
// 5. Route lama source=rip dihapus, lalu route hasil perhitungan baru dipasang
// Jika link diputus, RunRIP berikutnya membaca topology baru sehingga stale route ikut hilang
const RIPInfinity = 16

type RIPStatus struct {
	Router        string
	Enabled       bool
	LearnedRoutes int
}

type ripRoute struct {
	Destination string
	NextHop     string
	Interface   int
	Metric      int
	Source      string
	FromRouter  string
}

type ripAdjacency struct {
	From      *core.Router
	To        *core.Router
	FromIP    string
	ToIP      string
	FromIface int
	ToIface   int
}

// SetRIPEnabled aktifkan/nonaktifkan RIP pada satu router
func (t *Topology) SetRIPEnabled(name string, enabled bool) error {
	n := t.GetNode(name)
	if n == nil {
		return fmt.Errorf("router '%s' not found", name)
	}

	r, ok := n.Device.(*core.Router)
	if !ok {
		return fmt.Errorf("node '%s' is not a router", name)
	}

	r.RIPEnabled = enabled
	return nil
}

// aktifkan/nonaktifkan RIP pada semua router
func (t *Topology) SetRIPEnabledAll(enabled bool) int {
	count := 0
	for _, n := range t.Nodes() {
		r, ok := n.Device.(*core.Router)
		if !ok {
			continue
		}
		r.RIPEnabled = enabled
		count++
	}
	return count
}

// kembalikan status RIP dan jumlah route RIP tiap router
func (t *Topology) RIPStatuses() []RIPStatus {
	statuses := make([]RIPStatus, 0)
	for _, n := range t.Nodes() {
		r, ok := n.Device.(*core.Router)
		if !ok {
			continue
		}

		status := RIPStatus{
			Router:  r.Name,
			Enabled: r.RIPEnabled,
		}
		for _, route := range r.RoutingTable {
			if route.Source == core.RouteSourceRIP {
				status.LearnedRoutes++
			}
		}
		statuses = append(statuses, status)
	}

	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i].Router < statuses[j].Router
	})
	return statuses
}

// Hapus semua route yang dipelajari dari RIP
func (t *Topology) ClearRIPRoutes() int {
	removed := 0
	for _, n := range t.Nodes() {
		r, ok := n.Device.(*core.Router)
		if !ok {
			continue
		}

		filtered := r.RoutingTable[:0]
		for _, route := range r.RoutingTable {
			if route.Source == core.RouteSourceRIP {
				removed++
				continue
			}
			filtered = append(filtered, route)
		}
		r.RoutingTable = filtered
	}
	return removed
}

// jalankan pertukaran distance vector selama beberapa round
func (t *Topology) RunRIP(rounds int) error {
	routers := t.ripEnabledRouters()
	if len(routers) == 0 {
		return fmt.Errorf("no RIP-enabled routers")
	}
	if rounds <= 0 {
		rounds = len(routers)
	}

	vectors := t.initialRIPVectors(routers)
	adjacencies := t.ripAdjacencies()
	if len(adjacencies) == 0 {
		t.applyRIPVectors(routers, vectors)
		fmt.Println("[RIP] no router adjacencies found")
		return nil
	}

	for round := 1; round <= rounds; round++ {
		changed := false
		snapshot := cloneRIPVectors(vectors)

		fmt.Printf("[RIP/UDP] round %d broadcast update\n", round)

		for _, adj := range adjacencies {
			if !adj.From.RIPEnabled || !adj.To.RIPEnabled {
				continue
			}

			for _, advertised := range sortedRIPRoutes(snapshot[adj.From.Name]) {
				if advertised.FromRouter == adj.To.Name {
					continue
				}

				metric := advertised.Metric + 1
				if metric >= RIPInfinity {
					continue
				}

				fmt.Printf("[RIP/UDP] %s -> %s advertises %s metric=%d\n",
					adj.From.Name, adj.To.Name, advertised.Destination, advertised.Metric)

				candidate := ripRoute{
					Destination: advertised.Destination,
					NextHop:     adj.FromIP,
					Interface:   adj.ToIface,
					Metric:      metric,
					Source:      core.RouteSourceRIP,
					FromRouter:  adj.From.Name,
				}

				if updateRIPVector(vectors[adj.To.Name], candidate) {
					changed = true
					fmt.Printf("[RIP] %s learned %s via %s metric=%d\n",
						adj.To.Name, candidate.Destination, candidate.NextHop, candidate.Metric)
				}
			}
		}

		if !changed {
			fmt.Printf("[RIP] converged after round %d\n", round)
			break
		}
	}

	t.applyRIPVectors(routers, vectors)
	return nil
}

// ambil router yang sedang mengaktifkan RIP
func (t *Topology) ripEnabledRouters() []*core.Router {
	routers := make([]*core.Router, 0)
	for _, n := range t.Nodes() {
		r, ok := n.Device.(*core.Router)
		if !ok || !r.RIPEnabled {
			continue
		}
		routers = append(routers, r)
	}

	sort.Slice(routers, func(i, j int) bool {
		return routers[i].Name < routers[j].Name
	})
	return routers
}

//buat vector awal dari connected network tiap router
func (t *Topology) initialRIPVectors(routers []*core.Router) map[string]map[string]ripRoute {
	vectors := make(map[string]map[string]ripRoute, len(routers))
	for _, r := range routers {
		vector := make(map[string]ripRoute)

		ifaceIDs := make([]int, 0, len(r.RouterInterfaces))
		for id := range r.RouterInterfaces {
			ifaceIDs = append(ifaceIDs, id)
		}
		sort.Ints(ifaceIDs)

		for _, id := range ifaceIDs {
			conf := r.RouterInterfaces[id]
			if conf.IPAddress == "" {
				continue
			}
			if !routerInterfaceIsUp(r, id, conf) {
				continue
			}

			destination, err := connectedNetwork(conf.IPAddress)
			if err != nil {
				fmt.Printf("[RIP] %s skipped invalid interface %d CIDR %q: %v\n",
					r.Name, id, conf.IPAddress, err)
				continue
			}

			vector[destination] = ripRoute{
				Destination: destination,
				Interface:   id,
				Metric:      0,
				Source:      "connected",
				FromRouter:  r.Name,
			}
		}

		vectors[r.Name] = vector
	}
	return vectors
}

// cari hubungan router ke router yang bisa tukar RIP
func (t *Topology) ripAdjacencies() []ripAdjacency {
	adjacencies := make([]ripAdjacency, 0)

	for _, link := range t.links {
		if link == nil || link.EndpointA == nil || link.EndpointB == nil {
			continue
		}

		routerA, okA := t.routerForInterface(link.EndpointA)
		routerB, okB := t.routerForInterface(link.EndpointB)
		if !okA || !okB || routerA == routerB {
			continue
		}

		ifaceA, confA, okA := routerInterfaceByPhysicalPort(routerA, link.EndpointA.Name)
		ifaceB, confB, okB := routerInterfaceByPhysicalPort(routerB, link.EndpointB.Name)
		if !okA || !okB {
			continue
		}

		if confA.VLANID != confB.VLANID {
			continue
		}

		ipA := cleanIPFromCIDR(confA.IPAddress)
		ipB := cleanIPFromCIDR(confB.IPAddress)
		if ipA == "" || ipB == "" || !sameIPNetwork(confA.IPAddress, ipB) || !sameIPNetwork(confB.IPAddress, ipA) {
			continue
		}

		adjacencies = append(adjacencies,
			ripAdjacency{
				From:      routerA,
				To:        routerB,
				FromIP:    ipA,
				ToIP:      ipB,
				FromIface: ifaceA,
				ToIface:   ifaceB,
			},
			ripAdjacency{
				From:      routerB,
				To:        routerA,
				FromIP:    ipB,
				ToIP:      ipA,
				FromIface: ifaceB,
				ToIface:   ifaceA,
			},
		)
	}

	sort.Slice(adjacencies, func(i, j int) bool {
		a, b := adjacencies[i], adjacencies[j]
		if a.From.Name != b.From.Name {
			return a.From.Name < b.From.Name
		}
		if a.To.Name != b.To.Name {
			return a.To.Name < b.To.Name
		}
		if a.FromIface != b.FromIface {
			return a.FromIface < b.FromIface
		}
		return a.ToIface < b.ToIface
	})
	return adjacencies
}

// ambil router pemilik sebuah interface
func (t *Topology) routerForInterface(iface *core.Interface) (*core.Router, bool) {
	if iface == nil {
		return nil, false
	}

	n := t.GetNode(iface.OwnerName)
	if n == nil {
		return nil, false
	}

	r, ok := n.Device.(*core.Router)
	return r, ok
}

// cari logical interface router dari port fisik
func routerInterfaceByPhysicalPort(r *core.Router, portName string) (int, core.RouterIfaceConfig, bool) {
	physicalPort, err := strconv.Atoi(strings.TrimSpace(portName))
	if err != nil || physicalPort <= 0 {
		return 0, core.RouterIfaceConfig{}, false
	}

	ids := make([]int, 0, len(r.RouterInterfaces))
	for id := range r.RouterInterfaces {
		ids = append(ids, id)
	}
	sort.Ints(ids)

	for _, id := range ids {
		conf := r.RouterInterfaces[id]
		port := conf.Port
		if port == 0 {
			port = id
		}
		if port == physicalPort {
			return id, conf, true
		}
	}
	return 0, core.RouterIfaceConfig{}, false
}

// routerInterfaceIsUp memastikan interface router punya kabel aktif
func routerInterfaceIsUp(r *core.Router, id int, conf core.RouterIfaceConfig) bool {
	physicalPort := conf.Port
	if physicalPort == 0 {
		physicalPort = id
	}

	iface := r.GetInterface(strconv.Itoa(physicalPort))
	return iface != nil && iface.IsConnected()
}

// ubah IP CIDR interface menjadi network CIDR.
func connectedNetwork(cidr string) (string, error) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("invalid IPv4 CIDR")
	}

	network.IP = network.IP.To4()
	return network.String(), nil
}

// ambil alamat IP tanpa prefix CIDR
func cleanIPFromCIDR(cidr string) string {
	ipPart, _, ok := strings.Cut(strings.TrimSpace(cidr), "/")
	if !ok {
		return ""
	}

	ip := net.ParseIP(strings.TrimSpace(ipPart))
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return ip.To4().String()
}

// salin vector supaya satu round pakai snapshot 
func cloneRIPVectors(src map[string]map[string]ripRoute) map[string]map[string]ripRoute {
	cloned := make(map[string]map[string]ripRoute, len(src))
	for routerName, routes := range src {
		clonedRoutes := make(map[string]ripRoute, len(routes))
		for destination, route := range routes {
			clonedRoutes[destination] = route
		}
		cloned[routerName] = clonedRoutes
	}
	return cloned
}

// urutkan route -> hasil perhitungan deterministik
func sortedRIPRoutes(routes map[string]ripRoute) []ripRoute {
	out := make([]ripRoute, 0, len(routes))
	for _, route := range routes {
		out = append(out, route)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Destination != out[j].Destination {
			return out[i].Destination < out[j].Destination
		}
		if out[i].Metric != out[j].Metric {
			return out[i].Metric < out[j].Metric
		}
		if out[i].FromRouter != out[j].FromRouter {
			return out[i].FromRouter < out[j].FromRouter
		}
		return out[i].NextHop < out[j].NextHop
	})
	return out
}

// pasang kandidate jika route baru lebih baik
func updateRIPVector(vector map[string]ripRoute, candidate ripRoute) bool {
	current, exists := vector[candidate.Destination]
	if !exists {
		vector[candidate.Destination] = candidate
		return true
	}

	if current.Source == "connected" {
		return false
	}

	if candidate.Metric < current.Metric {
		vector[candidate.Destination] = candidate
		return true
	}

	if candidate.Metric == current.Metric && candidateTieBreaksBefore(candidate, current) {
		vector[candidate.Destination] = candidate
		return true
	}

	return false
}

// pilih route saat metric sama
func candidateTieBreaksBefore(candidate, current ripRoute) bool {
	if candidate.FromRouter != current.FromRouter {
		return candidate.FromRouter < current.FromRouter
	}
	if candidate.NextHop != current.NextHop {
		return candidate.NextHop < current.NextHop
	}
	return candidate.Interface < current.Interface
}

// cek apakah destination sudah connected
func hasConnectedNetwork(r *core.Router, destination string) bool {
	for _, conf := range r.RouterInterfaces {
		if conf.IPAddress == "" {
			continue
		}

		network, err := connectedNetwork(conf.IPAddress)
		if err == nil && network == destination {
			return true
		}
	}
	return false
}

// cek destination sudah punya static route
func hasStaticRoute(r *core.Router, destination string) bool {
	for _, route := range r.RoutingTable {
		if route.Destination != destination {
			continue
		}
		if route.Source == "" || route.Source == core.RouteSourceStatic {
			return true
		}
	}
	return false
}

// ganti route RIP lama dengan hasil perhitungan terbaru
func (t *Topology) applyRIPVectors(routers []*core.Router, vectors map[string]map[string]ripRoute) {
	for _, r := range routers {
		filtered := r.RoutingTable[:0]
		for _, route := range r.RoutingTable {
			if route.Source == core.RouteSourceRIP {
				continue
			}
			filtered = append(filtered, route)
		}
		r.RoutingTable = filtered

		for _, route := range sortedRIPRoutes(vectors[r.Name]) {
			if route.Source != core.RouteSourceRIP {
				continue
			}
			if hasConnectedNetwork(r, route.Destination) || hasStaticRoute(r, route.Destination) {
				continue
			}

			r.RoutingTable = append(r.RoutingTable, core.Route{
				Destination: route.Destination,
				NextHop:     route.NextHop,
				Interface:   route.Interface,
				Metric:      route.Metric,
				Source:      core.RouteSourceRIP,
			})
		}
	}
}

// cek apakah target IP berada di network CIDR lokal
func sameIPNetwork(localCIDR, targetIP string) bool {
	ip := net.ParseIP(strings.TrimSpace(targetIP))
	if ip == nil || ip.To4() == nil {
		return false
	}

	_, network, err := net.ParseCIDR(strings.TrimSpace(localCIDR))
	if err != nil {
		return false
	}
	return network.Contains(ip.To4())
}
