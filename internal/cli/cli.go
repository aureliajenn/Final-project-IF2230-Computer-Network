package cli

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"magi-system/internal/config"
	"magi-system/internal/core"
	"magi-system/internal/layer3"
	"magi-system/internal/layer7"
	"magi-system/internal/middleboxes"
	"magi-system/internal/utils"
)

type CLI struct {
	topology    *config.Topology
	services    *layer7.ServiceManager
	reader      *bufio.Reader
	httpServers map[string]*layer7.HTTPServer
}

func New(topo *config.Topology) *CLI {
	return &CLI{
		topology:    topo,
		services:    layer7.NewServiceManager(),
		reader:      bufio.NewReader(os.Stdin),
		httpServers: make(map[string]*layer7.HTTPServer),
	}
}

func NewWithReader(topo *config.Topology, r io.Reader) *CLI {
	return &CLI{
		topology: topo,
		services: layer7.NewServiceManager(),
		reader:   bufio.NewReader(r),
	}
}

func (c *CLI) Run() {
	fmt.Println("          GOUGU PACKET TRACER             ")
	fmt.Println("   MAGI SYSTEM — OSI Layer Simulator      ")
	fmt.Println("Type 'help' for a list of commands.")

	for {
		fmt.Print("Magi> ")
		line, err := c.reader.ReadString('\n')
		if err != nil {
			fmt.Println("\n[MAGI] Shutting down. Goodbye.")
			return
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if done := c.Dispatch(line); done {
			fmt.Println("[MAGI] Shutting down. Goodbye.")
			return
		}
	}
}

func (c *CLI) Dispatch(line string) bool {
	tokens := fields(line)
	if len(tokens) == 0 {
		return false
	}

	cmd := strings.ToLower(tokens[0])
	args := tokens[1:]

	switch cmd {
	case "exit", "quit":
		return true

	case "help":
		c.cmdHelp()

	case "create":
		c.cmdCreate(args)

	case "link":
		c.cmdLink(args)

	case "unlink":
		c.cmdUnlink(args)

	case "topology":
		c.cmdTopology()

	case "show":
		c.cmdShow(args)

	case "save":
		c.cmdSave(args)

	case "load":
		c.cmdLoad(args)

	case "rip":
		c.cmdRIP(args)
	case "visualize":
		c.cmdVisualize(args)

	default:
		if n := c.topology.GetNode(tokens[0]); n != nil {
			if len(args) > 0 {
				subCmd := strings.ToLower(args[0])
				subArgs := args[1:]

				switch subCmd {
				case "ping":
					c.cmdPing(n, subArgs)
					return false
				case "traceroute", "tracert":
					c.cmdTraceroute(n, subArgs)
					return false
				case "mac":
					c.cmdMac([]string{n.Name})
					return false
				case "arp":
					c.cmdArp([]string{n.Name})
					return false
				case "route":
					c.cmdRoute([]string{n.Name})
					return false
				case "tcp_connect":
					c.cmdTCPConnect(n, subArgs)
					return false
				case "dhcp_discover":
					c.cmdDHCPDiscover(n, subArgs)
					return false
				case "dhcp_server":
					c.cmdDHCPServer(n, subArgs)
					return false
				case "dns_server":
					c.cmdDNSServer(n, subArgs)
					return false
				case "dns_query":
					c.cmdDNSQuery(n, subArgs)
					return false
				case "dns_record":
					c.cmdDNSRecord(n, subArgs)
					return false
				case "http_server":
					c.cmdHTTPServer(n, subArgs)
					return false
				case "http_get":
					c.cmdHTTPGet(n, subArgs)
					return false
				case "acl":
					c.cmdACL(n, subArgs)
					return false
				case "nat":
					c.cmdNAT(n, subArgs)
					return false
				}
			}
		}
		fmt.Printf("[ERROR] Unknown command: '%s'. Type 'help' for usage.\n", cmd)
	}
	return false
}

func (c *CLI) cmdHelp() {
	fmt.Print(`
Available commands:
  create host   <name> [ip=<cidr>] [gw=<ip>]                                                          Create a new host node
  create switch <name> [ports=<n>] [vlan=<port>:access:<vlan_id>] [vlan=<port>:trunk]                 Create a switch, vlan arg may be repeated
  create router <name> [if=<id>:<port>:<vlan_id>:<cidr>] [route=<destination>:<next_hop>:<interface>] Create a router, if and route args may be repeated

  link   <node1>[:<port>] <node2>[:<port>] [delay_ms] [mtu=<n>]
                                                       Connect two node interfaces with a cable.
                                                       Omitting :<port> auto-assigns the next free port.
                                                       Default MTU is 1500 bytes.
  unlink <node1>:<port> <node2>:<port>                Disconnect the cable between two interfaces

  topology                          Print a summary of the current topology
  show   <node>                     Print detailed information about one node
  <switch> mac                      Print MAC Address Table of a switch
  <host|router> arp                 Print ARP Cache
  <router> route                    Print Routing Table
  <host> ping <ip>                  Send ICMP Echo Request to target IP
  <host> traceroute <ip>            Trace route to target IP hop-by-hop
  <host> tcp_connect <ip> <port>    Run a TCP 3-way handshake
  <host> dhcp_discover [server_ip]  Request IP allocation via DHCP (DORA)
  <host> dhcp_server start <pool_start> <pool_end> [gateway] [dns]
                                    Start DHCP server with IP pool
  <host> dhcp_server stop           Stop DHCP server
  <host> dns_server start           Start DNS server
  <host> dns_server stop            Stop DNS server
  <host> dns_query <domain> <server_ip>
                                    Resolve a domain name via DNS (A record)
  <host> dns_record add <domain> <ip>
                                    Register a DNS A record on this host's DNS server
  <host> dns_record list            List all DNS records registered on this host
  <host> http_server start [folder] Start a static HTTP server on port 80
  <host> http_server stop           Stop the host HTTP server
  <host> http_get <ip-or-url>       Fetch a page over MAGI TCP/HTTP
  save   [filename]                 Save topology to JSON (default: topology.json)
  load   [filename]                 Load topology from JSON (default: topology.json)

  <router> acl add <id> <seq> <permit|deny> [src=<cidr|any>] [dst=<cidr|any>] [proto=<any|icmp|tcp|udp>] [sport=<port|any>] [dport=<port|any>]
  <router> acl apply <id> <interface> <in|out>
  <router> acl unapply <interface> <in|out>
  <router> acl remove <id> <seq>
  <router> acl clear <id>
  <router> acl list

  <router> nat enable <public-ip> <inside-iface-id> <outside-iface-id>
                                    Enable NAT/PAT on a router interface pair
  <router> nat disable              Disable NAT and remove the translation table
  <router> nat show                 Print the current NAT translation table
  <router> nat clear                Clear all NAT entries (keep NAT enabled)

  rip enable [all|router]            Enable RIP on all routers or one router
  rip disable [all|router]           Disable RIP on all routers or one router
  rip run [rounds]                   Run RIP routing update rounds
  rip clear                          Remove all learned RIP routes
  rip status                         Print RIP status for all routers
  visualize [filename]              Export topology as interactive HTML graph (default: topology.html)

  help                              Show this message
  exit / quit                       Quit the simulator

`)
}

// handles create <host|switch|router> <name>
func (c *CLI) cmdCreate(args []string) {
	if len(args) < 2 {
		fmt.Println("[ERROR] Usage: create <host|switch|router> <name>")
		return
	}

	kind := strings.ToLower(args[0])
	name := args[1]
	extraArgs := args[2:]

	var n *core.Node
	switch kind {
	case "host":
		h := core.NewHost(name)
		if err := applyHostCreateArgs(h, extraArgs); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		layer3.AttachHostHooks(h)
		layer3.AttachFragmentHooks(h)
		layer3.AttachTCPHostHooks(h)
		n = h.Node
	case "switch":
		sw := core.NewSwitch(name)
		if err := applySwitchCreateArgs(sw, extraArgs); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		if err := sw.ValidateConfig(); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		n = sw.Node
	case "router":
		r := core.NewRouter(name)
		if err := applyRouterCreateArgs(r, extraArgs); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		config.AttachDefaultRouterHooks(r)
		layer3.AttachRouterFragmentHooks(r)
		n = r.Node
	default:
		fmt.Printf("[ERROR] Unknown device type '%s'. Use: host, switch, router.\n", kind)
		return
	}

	if err := c.topology.AddNode(n); err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	fmt.Printf("[OK] Created %s '%s'.\n", kind, name)
}

func applyHostCreateArgs(h *core.Host, args []string) error {
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok {
			return fmt.Errorf("invalid host arg '%s'; expected key=value", arg)
		}

		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)

		if key == "" || value == "" {
			return fmt.Errorf("invalid host arg '%s'; key and value must not be empty", arg)
		}

		switch key {
		case "ip":
			if _, _, err := net.ParseCIDR(value); err != nil {
				return fmt.Errorf("invalid host ip '%s'; expected CIDR notation like 192.168.1.10/24", value)
			}
			h.IPAddress = value

		case "gw", "gateway":
			if net.ParseIP(value).To4() == nil {
				return fmt.Errorf("invalid host gateway '%s'; expected IPv4 address", value)
			}
			h.DefaultGateway = value

		default:
			return fmt.Errorf("unknown host arg '%s'; supported args: ip=<cidr>, gw=<ip>", key)
		}
	}

	return nil
}

func applySwitchCreateArgs(sw *core.Switch, args []string) error {
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok {
			return fmt.Errorf("invalid switch arg '%s'; expected key=value", arg)
		}

		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)

		if key == "" || value == "" {
			return fmt.Errorf("invalid switch arg '%s'; key and value must not be empty", arg)
		}

		switch key {
		case "ports":
			numPorts, err := strconv.Atoi(value)
			if err != nil || numPorts < 0 {
				return fmt.Errorf("invalid switch ports '%s'; expected non-negative integer", value)
			}
			sw.NumPorts = numPorts

		case "vlan":
			vlan, err := parseSwitchVLANArg(value)
			if err != nil {
				return err
			}
			sw.VLANs = append(sw.VLANs, vlan)

		default:
			return fmt.Errorf("unknown switch arg '%s'; supported args: ports=<n>, vlan=<port>:access:<vlan_id>, vlan=<port>:trunk", key)
		}
	}

	return nil
}

func parseSwitchVLANArg(value string) (core.VLAN, error) {
	parts := strings.Split(value, ":")
	if len(parts) < 2 {
		return core.VLAN{}, fmt.Errorf("invalid vlan arg '%s'; expected <port>:access:<vlan_id> or <port>:trunk", value)
	}

	port, err := strconv.Atoi(parts[0])
	if err != nil || port <= 0 {
		return core.VLAN{}, fmt.Errorf("invalid vlan port '%s'; expected positive integer", parts[0])
	}

	mode := strings.ToLower(strings.TrimSpace(parts[1]))

	switch mode {
	case "access":
		if len(parts) != 3 {
			return core.VLAN{}, fmt.Errorf("invalid access vlan arg '%s'; expected <port>:access:<vlan_id>", value)
		}

		vlanID, err := strconv.Atoi(parts[2])
		if err != nil || vlanID <= 0 || vlanID > 4095 {
			return core.VLAN{}, fmt.Errorf("invalid vlan id '%s'; expected 1-4095", parts[2])
		}

		return core.VLAN{
			Port:   port,
			Mode:   "access",
			VLANID: vlanID,
		}, nil

	case "trunk":
		if len(parts) != 2 {
			return core.VLAN{}, fmt.Errorf("invalid trunk vlan arg '%s'; expected <port>:trunk", value)
		}

		return core.VLAN{
			Port: port,
			Mode: "trunk",
		}, nil

	default:
		return core.VLAN{}, fmt.Errorf("invalid vlan mode '%s'; expected access or trunk", mode)
	}
}

type parsedRouterInterface struct {
	ID     int
	Config core.RouterIfaceConfig
}

func applyRouterCreateArgs(r *core.Router, args []string) error {
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok {
			return fmt.Errorf("invalid router arg '%s'; expected key=value", arg)
		}

		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)

		if key == "" || value == "" {
			return fmt.Errorf("invalid router arg '%s'; key and value must not be empty", arg)
		}

		switch key {
		case "if", "iface", "interface":
			parsed, err := parseRouterInterfaceArg(value)
			if err != nil {
				return err
			}
			if _, exists := r.RouterInterfaces[parsed.ID]; exists {
				return fmt.Errorf("router %s already has logical interface %d", r.Name, parsed.ID)
			}

			portName := strconv.Itoa(parsed.Config.Port)
			if r.GetInterface(portName) == nil {
				if _, err := r.AddInterface(portName); err != nil {
					return fmt.Errorf("router %s interface %s: %w", r.Name, portName, err)
				}
			}

			r.RouterInterfaces[parsed.ID] = parsed.Config

		case "route":
			route, err := parseRouterRouteArg(value)
			if err != nil {
				return err
			}
			r.RoutingTable = append(r.RoutingTable, route)

		default:
			return fmt.Errorf("unknown router arg '%s'; supported args: if=<id>:<port>:<cidr>, if=<id>:<port>:<vlan_id>:<cidr>, route=<destination>:<next_hop>:<interface>", key)
		}
	}

	for _, route := range r.RoutingTable {
		if _, ok := r.RouterInterfaces[route.Interface]; !ok {
			return fmt.Errorf("router %s route %s references unknown interface %d", r.Name, route.Destination, route.Interface)
		}
	}

	return nil
}

func parseRouterInterfaceArg(value string) (parsedRouterInterface, error) {
	parts := strings.Split(value, ":")
	var idPart, portPart, vlanPart, cidr string
	switch len(parts) {
	case 3:
		idPart = parts[0]
		portPart = parts[1]
		vlanPart = "0"
		cidr = parts[2]

	case 4:
		idPart = parts[0]
		portPart = parts[1]
		vlanPart = parts[2]
		cidr = parts[3]

	default:
		return parsedRouterInterface{}, fmt.Errorf("invalid router interface arg '%s'; expected <id>:<port>:<cidr> or <id>:<port>:<vlan_id>:<cidr>", value)
	}

	id, err := strconv.Atoi(strings.TrimSpace(idPart))
	if err != nil || id <= 0 {
		return parsedRouterInterface{}, fmt.Errorf("invalid router interface id '%s'; expected positive integer", idPart)
	}

	port, err := strconv.Atoi(strings.TrimSpace(portPart))
	if err != nil || port <= 0 {
		return parsedRouterInterface{}, fmt.Errorf("invalid router interface port '%s'; expected positive integer", portPart)
	}

	vlanID, err := strconv.Atoi(strings.TrimSpace(vlanPart))
	if err != nil || vlanID < 0 || vlanID > 4095 {
		return parsedRouterInterface{}, fmt.Errorf("invalid router vlan_id '%s'; expected 0-4095", vlanPart)
	}

	cidr = strings.TrimSpace(cidr)
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return parsedRouterInterface{}, fmt.Errorf("invalid router interface ip '%s'; expected CIDR notation like 192.168.1.1/24", cidr)
	}

	return parsedRouterInterface{
		ID: id,
		Config: core.RouterIfaceConfig{
			Port:      port,
			VLANID:    vlanID,
			IPAddress: cidr,
		},
	}, nil
}

func parseRouterRouteArg(value string) (core.Route, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 3 {
		return core.Route{}, fmt.Errorf("invalid router route arg '%s'; expected <destination>:<next_hop>:<interface>", value)
	}

	destination := strings.TrimSpace(parts[0])
	if ip, _, err := net.ParseCIDR(destination); err != nil || ip.To4() == nil {
		return core.Route{}, fmt.Errorf("invalid route destination '%s'; expected CIDR notation", destination)
	}

	nextHop := strings.TrimSpace(parts[1])
	if nextHop == "-" || strings.EqualFold(nextHop, "direct") {
		nextHop = ""
	}
	if nextHop != "" && net.ParseIP(nextHop).To4() == nil {
		return core.Route{}, fmt.Errorf("invalid route next_hop '%s'; expected IPv4 address, direct, or -", nextHop)
	}

	outInterface, err := strconv.Atoi(parts[2])
	if err != nil || outInterface <= 0 {
		return core.Route{}, fmt.Errorf("invalid route interface '%s'; expected positive integer", parts[2])
	}

	return core.Route{
		Destination: destination,
		NextHop:     nextHop,
		Interface:   outInterface,
	}, nil
}

// handles link <ep1> <ep2> [delay_ms] [mtu=<n>]
func (c *CLI) cmdLink(args []string) {
	if len(args) < 2 {
		fmt.Println("[ERROR] Usage: link <node1>[:<port>] <node2>[:<port>] [delay_ms] [mtu=<n>]")
		return
	}
	ep1, ep2 := args[0], args[1]
	delay := 0
	mtu := 0 // use default (1500)

	for _, arg := range args[2:] {
		if key, value, ok := strings.Cut(arg, "="); ok {
			switch strings.ToLower(key) {
			case "mtu":
				v, err := strconv.Atoi(value)
				if err != nil || v <= 0 {
					fmt.Printf("[ERROR] Invalid MTU '%s'. Must be a positive integer.\n", value)
					return
				}
				mtu = v
			default:
				fmt.Printf("[ERROR] Unknown link option '%s'.\n", key)
				return
			}
		} else {
			if _, err := fmt.Sscanf(arg, "%d", &delay); err != nil || delay < 0 {
				fmt.Printf("[ERROR] Invalid delay '%s'. Must be a non-negative integer (ms).\n", arg)
				return
			}
		}
	}

	link, err := c.topology.ConnectWithMTU(ep1, ep2, delay, mtu)
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	fmt.Printf("[OK] Linked: %s\n", link.String())
	c.refreshRIPAfterTopologyChange("link")
}

// handles unlink <ep1> <ep2>
func (c *CLI) cmdUnlink(args []string) {
	if len(args) < 2 {
		fmt.Println("[ERROR] Usage: unlink <node1>:<port> <node2>:<port>")
		return
	}
	if err := c.topology.Disconnect(args[0], args[1]); err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	fmt.Printf("[OK] Unlinked %s <-> %s.\n", args[0], args[1])
	c.refreshRIPAfterTopologyChange("unlink")
}

// prints a summary of all nodes and links.
func (c *CLI) cmdTopology() {
	nodes := c.topology.Nodes()
	links := c.topology.Links()

	if len(nodes) == 0 {
		fmt.Println("[TOPOLOGY] No nodes in simulation.")
		return
	}

	fmt.Printf("\n-- Topology: %d node(s), %d link(s) --\n\n", len(nodes), len(links))

	fmt.Println("Nodes:")
	for _, n := range nodes {
		ifaces := n.Interfaces()
		fmt.Printf("  [%s] %s  (%d interface(s))\n",
			strings.ToUpper(string(n.Type)), n.Name, len(ifaces))
		for _, iface := range ifaces {
			connStatus := "unplugged"
			if iface.IsConnected() {
				link := iface.GetLink()
				other := link.EndpointA
				if other == iface {
					other = link.EndpointB
				}
				connStatus = fmt.Sprintf("connected to %s  [%dms]",
					other.FullName(), link.DelayMs)
			}
			fmt.Printf("      port %-4s  MAC: %s  — %s\n",
				iface.Name, iface.MAC, connStatus)
		}
	}

	if len(links) > 0 {
		fmt.Println("\nLinks:")
		for _, l := range links {
			fmt.Printf("  %s\n", l.String())
		}
	}
	fmt.Println()
}

// prints detailed information about a single node.
func (c *CLI) cmdShow(args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: show <node>")
		return
	}
	name := args[0]
	n := c.topology.GetNode(name)
	if n == nil {
		fmt.Printf("[ERROR] Node '%s' not found.\n", name)
		return
	}

	ifaces := n.Interfaces()
	fmt.Printf("\n── Node: %s  [%s] ──\n", n.Name, strings.ToUpper(string(n.Type)))

	if host, ok := n.Device.(*core.Host); ok {
		fmt.Printf("  IP: %s\n", host.IPAddress)
		if host.DefaultGateway != "" {
			fmt.Printf("  Gateway: %s\n", host.DefaultGateway)
		}
	}
	if router, ok := n.Device.(*core.Router); ok {
		for id, cfg := range router.RouterInterfaces {
			fmt.Printf("  Sub-interface %d: %s (port %d, VLAN %d)\n",
				id, cfg.IPAddress, cfg.Port, cfg.VLANID)
		}
	}

	fmt.Printf("  Interfaces: %d\n", len(ifaces))
	for _, iface := range ifaces {
		connStatus := "unplugged"
		if iface.IsConnected() {
			link := iface.GetLink()
			other := link.EndpointA
			if other == iface {
				other = link.EndpointB
			}
			connStatus = fmt.Sprintf("-> %s  (delay %dms)", other.FullName(), link.DelayMs)
		}
		fmt.Printf("    port %-4s  MAC: %s  %s\n", iface.Name, iface.MAC, connStatus)
	}
	fmt.Println()
}

// handles save [filename]
func (c *CLI) cmdVisualize(args []string) {
	path := "topology.html"
	if len(args) > 0 {
		path = args[0]
	}
	html := utils.GenerateHTML(c.topology.Nodes(), c.topology.Links())
	if err := os.WriteFile(path, []byte(html), 0644); err != nil {
		fmt.Printf("[ERROR] Visualize failed: %v\n", err)
		return
	}
	fmt.Printf("[OK] Topology exported to '%s'.\n", path)
	exec.Command("xdg-open", path).Start() //nolint
}

func (c *CLI) cmdSave(args []string) {
	path := "topology.json"
	if len(args) > 0 {
		path = args[0]
	}
	if err := c.topology.Save(path); err != nil {
		fmt.Printf("[ERROR] Save failed: %v\n", err)
		return
	}
	fmt.Printf("[OK] Topology saved to '%s'.\n", path)
}

// handles load [filename]
func (c *CLI) cmdLoad(args []string) {
	path := "topology.json"
	if len(args) > 0 {
		path = args[0]
	}
	c.stopHTTPServers()
	if err := c.topology.Load(path); err != nil {
		fmt.Printf("[ERROR] Load failed: %v\n", err)
		return
	}
	fmt.Printf("[OK] Topology loaded from '%s' (%d nodes, %d links).\n",
		path, c.topology.NodeCount(), len(c.topology.Links()))
}

// fields splits a command line into tokens, respecting double-quoted strings
func fields(s string) []string {
	var tokens []string
	var current strings.Builder
	inQuote := false

	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
		case r == ' ' && !inQuote:
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}
	return tokens
}

// handles mac <switch_name>
func (c *CLI) cmdMac(args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: mac <switch_name>")
		return
	}
	nodeName := args[0]
	n := c.topology.GetNode(nodeName)
	if n == nil {
		fmt.Printf("[ERROR] Node '%s' not found.\n", nodeName)
		return
	}

	// Memastikan node yang dipanggil sebuah Switch
	sw, ok := n.Device.(*core.Switch)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Switch.\n", nodeName)
		return
	}

	fmt.Printf("\n          Mac Address Table\n")
	fmt.Printf("-------------------------------------------\n\n")
	fmt.Printf("%-7s %-17s %s\n", "Vlan", "Mac Address", "Ports")
	fmt.Printf("%-7s %-17s %s\n", "----", "-----------", "-----")

	if len(sw.MACTable) == 0 {
		fmt.Println("          (empty)")
	} else {
		for macKey, port := range sw.MACTable {
			parts := strings.SplitN(macKey, ":", 2)
			if len(parts) == 2 {
				vlanStr := parts[0]
				macStr := parts[1]
				fmt.Printf("%4s    %-17s %s\n", vlanStr, macStr, port)
			}
		}
	}
	fmt.Println()
}

// handles <host|router> arp
func (c *CLI) cmdArp(args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host|router> arp")
		return
	}
	nodeName := args[0]
	n := c.topology.GetNode(nodeName)
	if n == nil {
		fmt.Printf("[ERROR] Node '%s' not found.\n", nodeName)
		return
	}

	var cache map[string]string
	var label string

	switch dev := n.Device.(type) {
	case *core.Host:
		cache = dev.ARPCache
		label = "Host"
	case *core.Router:
		cache = dev.ARPCache
		label = "Router"
	default:
		fmt.Printf("[ERROR] Node '%s' is not a Host or Router.\n", nodeName)
		return
	}

	fmt.Printf("\n  ARP Cache for %s: %s  \n", label, n.Name)
	fmt.Printf("%-18s | %-18s\n", "IP Address", "MAC Address")
	fmt.Println(strings.Repeat("-", 40))

	if len(cache) == 0 {
		fmt.Println("(empty)")
	} else {
		for ip, mac := range cache {
			fmt.Printf("%-18s | %-18s\n", ip, mac)
		}
	}
	fmt.Println()
}

// handles <host> ping <ip>
func (c *CLI) cmdPing(node *core.Node, args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> ping <ip>")
		return
	}
	targetIP := args[0]

	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	fmt.Printf("\n[CLI] Instructing %s to ping %s...\n", host.Name, targetIP)
	layer3.SendPing(host, targetIP, 1)
	time.Sleep(300 * time.Millisecond)
}

func (c *CLI) cmdTraceroute(node *core.Node, args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> traceroute <ip>")
		return
	}
	targetIP := args[0]

	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	fmt.Printf("\n[CLI] Tracing route to %s from %s (Max 15 hops)...\n", targetIP, host.Name)

	// Mengirim Ping sambil menaikkan batas TTL dari 1 hingga maksimal 15 hop
	for ttl := uint8(1); ttl <= 15; ttl++ {
		seq := uint16(ttl)

		layer3.BeginTraceProbe(host, seq)

		start := time.Now()
		layer3.SendTraceroutePing(host, targetIP, seq, ttl)
		time.Sleep(300 * time.Millisecond)

		result, ok := layer3.GetTraceResult(host, seq)
		if !ok {
			fmt.Printf("%2d  *\n", ttl)
			continue
		}

		if result.Unreach {
			fmt.Printf("%2d  %s  unreachable\n", ttl, result.SourceIP)
			break
		}

		elapsed := result.RTT
		if elapsed == 0 {
			elapsed = time.Since(start)
		}

		fmt.Printf("%2d  %s  %v\n", ttl, result.SourceIP, elapsed)

		if result.Reached {
			break
		}
	}
	fmt.Println("Trace complete.")
}

func (c *CLI) cmdRoute(args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <router> route")
		return
	}

	nodeName := args[0]
	n := c.topology.GetNode(nodeName)
	if n == nil {
		fmt.Printf("[ERROR] Node '%s' not found.\n", nodeName)
		return
	}

	router, ok := n.Device.(*core.Router)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Router.\n", nodeName)
		return
	}

	fmt.Printf("\n  Routing Table for Router: %s\n", router.Name)
	fmt.Printf("%-18s | %-18s | %-9s | %-6s | %-8s\n", "Destination", "Next Hop", "Interface", "Metric", "Source")
	fmt.Println(strings.Repeat("-", 78))

	if len(router.RoutingTable) == 0 {
		fmt.Println("(empty)")
	} else {
		for _, route := range router.RoutingTable {
			nextHop := route.NextHop
			if nextHop == "" {
				nextHop = "direct"
			}

			source := route.Source
			if source == "" {
				source = core.RouteSourceStatic
			}

			metric := route.Metric
			if metric == 0 {
				metric = 1
			}

			fmt.Printf("%-18s | %-18s | %-9d | %-6d | %-8s\n", route.Destination, nextHop, route.Interface, metric, source)
		}
	}
	fmt.Println()
}

func (c *CLI) cmdTCPConnect(node *core.Node, args []string) {
	if len(args) < 2 {
		fmt.Println("[ERROR] Usage: <host> tcp_connect <ip> <port>")
		return
	}

	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	targetIP := args[0]
	port64, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil {
		fmt.Printf("[ERROR] Invalid TCP port '%s'\n", args[1])
		return
	}

	if targetHost := c.findHostByIP(targetIP); targetHost != nil {
		if _, err := layer3.ListenTCP(targetHost, uint16(port64)); err != nil {
			fmt.Printf("[TCP] Listen failed on %s:%d: %v\n", targetIP, port64, err)
			return
		}
	}

	if _, err := layer3.TCPConnect(host, targetIP, uint16(port64)); err != nil {
		fmt.Printf("[TCP] Connect failed: %v\n", err)
	}
}

func (c *CLI) cmdHTTPServer(node *core.Node, args []string) {
	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> http_server <start|stop> [folder]")
		return
	}

	switch strings.ToLower(args[0]) {
	case "start":
		root := "."
		if len(args) >= 2 {
			root = args[1]
		}
		if existing := c.httpServers[host.Name]; existing != nil {
			fmt.Printf("[HTTP] Server already running on %s. Stop it first.\n", host.Name)
			return
		}
		server, err := layer7.StartHTTPServer(host, root)
		if err != nil {
			fmt.Printf("[HTTP] Start failed: %v\n", err)
			return
		}
		c.registerHTTPServer(server)
		fmt.Printf("[HTTP] %s HTTP server started for root %s\n", host.Name, server.Root)
	case "stop":
		server := c.httpServers[host.Name]
		if server == nil {
			fmt.Printf("[HTTP] No HTTP server running on %s.\n", host.Name)
			return
		}
		if err := server.Stop(); err != nil {
			fmt.Printf("[HTTP] Stop failed: %v\n", err)
			return
		}
		c.unregisterHTTPServer(server)
		fmt.Printf("[HTTP] %s HTTP server stopped.\n", host.Name)
	default:
		fmt.Println("[ERROR] Usage: <host> http_server <start|stop> [folder]")
	}
}

func (c *CLI) cmdHTTPGet(node *core.Node, args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> http_get <ip-or-url>")
		return
	}
	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	resp, err := layer7.HTTPGet(host, args[0], c.pumpHTTPServers)
	if err != nil {
		fmt.Printf("[HTTP] GET failed: %v\n", err)
		return
	}

	fmt.Printf("\nHTTP/1.1 %d %s\n", resp.StatusCode, resp.Reason)
	if ct := resp.Headers["content-type"]; ct != "" {
		fmt.Printf("Content-Type: %s\n", ct)
	}
	fmt.Printf("Content-Length: %d\n\n", len(resp.Body))
	if len(resp.Body) > 0 {
		fmt.Print(string(resp.Body))
		if !strings.HasSuffix(string(resp.Body), "\n") {
			fmt.Println()
		}
	}
}

func (c *CLI) registerHTTPServer(server *layer7.HTTPServer) {
	c.httpServers[server.Host.Name] = server
	ip := strings.Split(server.Host.IPAddress, "/")[0]
	if ip != "" {
		c.httpServers[ip] = server
	}
}

func (c *CLI) unregisterHTTPServer(server *layer7.HTTPServer) {
	for key, registered := range c.httpServers {
		if registered == server {
			delete(c.httpServers, key)
		}
	}
}

func (c *CLI) pumpHTTPServers() {
	seen := make(map[*layer7.HTTPServer]bool)
	for _, server := range c.httpServers {
		if server == nil || seen[server] {
			continue
		}
		seen[server] = true
		server.HandlePending()
	}
}

func (c *CLI) stopHTTPServers() {
	seen := make(map[*layer7.HTTPServer]bool)
	for _, server := range c.httpServers {
		if server == nil || seen[server] {
			continue
		}
		seen[server] = true
		_ = server.Stop()
	}
	c.httpServers = make(map[string]*layer7.HTTPServer)
}

func (c *CLI) findHostByIP(ip string) *core.Host {
	for _, node := range c.topology.Nodes() {
		host, ok := node.Device.(*core.Host)
		if !ok {
			continue
		}
		if strings.Split(host.IPAddress, "/")[0] == ip {
			return host
		}
	}
	return nil
}

func (c *CLI) cmdDHCPDiscover(node *core.Node, args []string) {
	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	serverIP := ""
	if len(args) > 0 {
		serverIP = args[0]
	}

	if serverIP == "" {
		fmt.Printf("[DHCP] %s: Searching for DHCP server...\n", host.Name)
		if host.DefaultGateway != "" {
			serverIP = host.DefaultGateway
		} else {
			ifaces := host.Interfaces()
			if len(ifaces) > 0 && ifaces[0].IsConnected() {
				serverIP = strings.Split(host.IPAddress, "/")[0]
			}
		}
	}

	assignedIP, err := c.services.RunDHCPDiscover(host, serverIP)
	if err != nil {
		fmt.Printf("[ERROR] DHCP Discover failed: %v\n", err)
		return
	}
	fmt.Printf("[OK] %s: Assigned IP %s via DHCP\n", host.Name, assignedIP)
}

func (c *CLI) cmdDHCPServer(node *core.Node, args []string) {
	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> dhcp_server <start|stop> [pool_start] [pool_end] [gateway] [dns]")
		return
	}

	action := strings.ToLower(args[0])
	switch action {
	case "start":
		if len(args) < 3 {
			fmt.Println("[ERROR] Usage: <host> dhcp_server start <pool_start> <pool_end> [gateway] [dns]")
			return
		}
		poolStart := args[1]
		poolEnd := args[2]
		gateway := ""
		dns := ""
		if len(args) > 3 {
			gateway = args[3]
		}
		if len(args) > 4 {
			dns = args[4]
		}
		if err := c.services.StartDHCPServer(host, poolStart, poolEnd, gateway, dns); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		fmt.Printf("[OK] DHCP server started on %s (pool: %s - %s)\n", node.Name, poolStart, poolEnd)

	case "stop":
		if err := c.services.StopDHCPServer(host); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		fmt.Printf("[OK] DHCP server stopped on %s\n", node.Name)

	default:
		fmt.Printf("[ERROR] Unknown action '%s'. Use 'start' or 'stop'.\n", action)
	}
}

func (c *CLI) cmdDNSServer(node *core.Node, args []string) {
	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> dns_server <start|stop>")
		return
	}

	action := strings.ToLower(args[0])
	switch action {
	case "start":
		if err := c.services.StartDNSServer(host); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		fmt.Printf("[OK] DNS server started on %s\n", node.Name)

	case "stop":
		if err := c.services.StopDNSServer(host); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		fmt.Printf("[OK] DNS server stopped on %s\n", node.Name)

	default:
		fmt.Printf("[ERROR] Unknown action '%s'. Use 'start' or 'stop'.\n", action)
	}
}

func (c *CLI) cmdDNSQuery(node *core.Node, args []string) {
	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> dns_query <domain> [server_ip]")
		return
	}

	domain := args[0]
	serverIP := ""
	if len(args) > 1 {
		serverIP = args[1]
	}

	ip, err := c.services.ResolveDNS(host, domain, serverIP)
	if err != nil {
		fmt.Printf("[ERROR] DNS query for %s failed: %v\n", domain, err)
		return
	}
	fmt.Printf("[OK] %s resolves to %s\n", domain, ip)
}

func (c *CLI) cmdDNSRecord(node *core.Node, args []string) {
	host, ok := node.Device.(*core.Host)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Host.\n", node.Name)
		return
	}

	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <host> dns_record <add <domain> <ip>|list>")
		return
	}

	action := strings.ToLower(args[0])
	switch action {
	case "add":
		if len(args) < 3 {
			fmt.Println("[ERROR] Usage: <host> dns_record add <domain> <ip>")
			return
		}
		domain := args[1]
		ip := args[2]
		c.services.AddDNSRecord(host, domain, ip)
		fmt.Printf("[OK] DNS record: %s -> %s registered on %s\n", domain, ip, node.Name)

	case "list":
		records := c.services.ListDNSRecords(host)
		if len(records) == 0 {
			fmt.Printf("[DNS] No DNS records on %s\n", node.Name)
			return
		}
		fmt.Printf("\n  DNS Records on %s:\n", node.Name)
		fmt.Printf("%-30s | %-18s | %s\n", "Domain", "IP", "TTL")
		fmt.Println(strings.Repeat("-", 60))
		for _, r := range records {
			fmt.Printf("%-30s | %-18s | %d\n", r.Name, r.Value, r.TTL)
		}
		fmt.Println()

	default:
		fmt.Printf("[ERROR] Unknown action '%s'. Use 'add' or 'list'.\n", action)
	}
}

func (c *CLI) cmdACL(node *core.Node, args []string) {
	router, ok := node.Device.(*core.Router)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Router.\n", node.Name)
		return
	}
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <router> acl <add|apply|unapply|remove|clear|list> ...")
		return
	}

	switch strings.ToLower(args[0]) {
	case "add":
		c.cmdACLAdd(router, args[1:])
	case "apply":
		c.cmdACLApply(router, args[1:])
	case "unapply":
		c.cmdACLUnapply(router, args[1:])
	case "remove":
		c.cmdACLRemove(router, args[1:])
	case "clear":
		c.cmdACLClear(router, args[1:])
	case "list":
		c.cmdACLList(router)
	default:
		fmt.Println("[ERROR] Usage: <router> acl <add|apply|unapply|remove|clear|list> ...")
	}
}

func (c *CLI) cmdACLAdd(router *core.Router, args []string) {
	if len(args) < 3 {
		fmt.Println("[ERROR] Usage: <router> acl add <id> <seq> <permit|deny> [src=...] [dst=...] [proto=...] [sport=...] [dport=...]")
		return
	}

	aclID, err := parsePositiveInt(args[0], "ACL id")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	seq, err := parsePositiveInt(args[1], "ACL sequence")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}

	action, err := parseACLAction(args[2])
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}

	rule := core.ACLRule{
		ACLID:    aclID,
		Seq:      seq,
		Action:   action,
		SrcCIDR:  "any",
		DstCIDR:  "any",
		Protocol: "any",
	}

	for _, opt := range args[3:] {
		if err := applyACLRuleOption(&rule, opt); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
	}

	if (rule.SourcePort != nil || rule.DestPort != nil) &&
		rule.Protocol != "tcp" && rule.Protocol != "udp" {
		fmt.Println("[ERROR] sport/dport require proto=tcp or proto=udp")
		return
	}

	router.AddACLRule(rule)
	fmt.Printf("[OK] ACL %d seq %d %s added on %s.\n", aclID, seq, action, router.Name)
}

func (c *CLI) cmdACLApply(router *core.Router, args []string) {
	if len(args) != 3 {
		fmt.Println("[ERROR] Usage: <router> acl apply <id> <interface> <in|out>")
		return
	}

	aclID, err := parsePositiveInt(args[0], "ACL id")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	iface, err := parsePositiveInt(args[1], "interface")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	dir, err := parseACLDirection(args[2])
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}

	if err := router.ApplyACL(aclID, iface, dir); err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	fmt.Printf("[OK] Applied ACL %d to %s interface %d %s.\n", aclID, router.Name, iface, dir)
}

func (c *CLI) cmdACLUnapply(router *core.Router, args []string) {
	if len(args) != 2 {
		fmt.Println("[ERROR] Usage: <router> acl unapply <interface> <in|out>")
		return
	}

	iface, err := parsePositiveInt(args[0], "interface")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	dir, err := parseACLDirection(args[1])
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}

	if err := router.UnapplyACL(iface, dir); err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	fmt.Printf("[OK] Unapplied ACL from %s interface %d %s.\n", router.Name, iface, dir)
}

func (c *CLI) cmdACLRemove(router *core.Router, args []string) {
	if len(args) != 2 {
		fmt.Println("[ERROR] Usage: <router> acl remove <id> <seq>")
		return
	}

	aclID, err := parsePositiveInt(args[0], "ACL id")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	seq, err := parsePositiveInt(args[1], "ACL sequence")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}

	if !router.RemoveACLRule(aclID, seq) {
		fmt.Printf("[ERROR] ACL %d seq %d not found.\n", aclID, seq)
		return
	}
	fmt.Printf("[OK] Removed ACL %d seq %d.\n", aclID, seq)
}

func (c *CLI) cmdACLClear(router *core.Router, args []string) {
	if len(args) != 1 {
		fmt.Println("[ERROR] Usage: <router> acl clear <id>")
		return
	}

	aclID, err := parsePositiveInt(args[0], "ACL id")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}

	router.ClearACL(aclID)
	fmt.Printf("[OK] Cleared ACL %d.\n", aclID)
}

func (c *CLI) cmdACLList(router *core.Router) {
	fmt.Printf("\nACLs on %s\n", router.Name)

	ids := make([]int, 0, len(router.ACLs))
	for id := range router.ACLs {
		ids = append(ids, id)
	}
	sort.Ints(ids)

	if len(ids) == 0 {
		fmt.Println("(no ACL rules)")
	} else {
		for _, id := range ids {
			fmt.Printf("  ACL %d\n", id)
			for _, rule := range router.ACLs[id] {
				fmt.Printf("    seq %-4d %-6s src=%s dst=%s proto=%s sport=%s dport=%s\n",
					rule.Seq, rule.Action, rule.SrcCIDR, rule.DstCIDR,
					rule.Protocol, formatACLPort(rule.SourcePort), formatACLPort(rule.DestPort))
			}
		}
	}

	fmt.Println("\nBindings:")
	if len(router.ACLBindings) == 0 {
		fmt.Println("  (none)")
	} else {
		ifaces := make([]int, 0, len(router.ACLBindings))
		for iface := range router.ACLBindings {
			ifaces = append(ifaces, iface)
		}
		sort.Ints(ifaces)
		for _, iface := range ifaces {
			b := router.ACLBindings[iface]
			fmt.Printf("  interface %d: in=%s out=%s\n", iface, formatACLID(b.InACL), formatACLID(b.OutACL))
		}
	}
	fmt.Println()
}

func parseACLAction(value string) (core.ACLAction, error) {
	switch strings.ToLower(value) {
	case "permit":
		return core.ACLPermit, nil
	case "deny":
		return core.ACLDeny, nil
	default:
		return "", fmt.Errorf("invalid ACL action '%s'; expected permit or deny", value)
	}
}

func parseACLDirection(value string) (core.ACLDirection, error) {
	switch strings.ToLower(value) {
	case "in":
		return core.ACLIn, nil
	case "out":
		return core.ACLOut, nil
	default:
		return "", fmt.Errorf("invalid ACL direction '%s'; expected in or out", value)
	}
}

func parsePositiveInt(value, label string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", label)
	}
	return n, nil
}

func applyACLRuleOption(rule *core.ACLRule, arg string) error {
	key, value, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("invalid ACL option '%s'; expected key=value", arg)
	}

	key = strings.ToLower(strings.TrimSpace(key))
	value = strings.TrimSpace(value)

	switch key {
	case "src":
		cidr, err := normalizeACLAddress(value)
		if err != nil {
			return fmt.Errorf("invalid src: %w", err)
		}
		rule.SrcCIDR = cidr
	case "dst":
		cidr, err := normalizeACLAddress(value)
		if err != nil {
			return fmt.Errorf("invalid dst: %w", err)
		}
		rule.DstCIDR = cidr
	case "proto":
		proto, err := normalizeACLProtocol(value)
		if err != nil {
			return err
		}
		rule.Protocol = proto
	case "sport":
		port, err := parseACLPort(value)
		if err != nil {
			return fmt.Errorf("invalid sport: %w", err)
		}
		rule.SourcePort = port
	case "dport":
		port, err := parseACLPort(value)
		if err != nil {
			return fmt.Errorf("invalid dport: %w", err)
		}
		rule.DestPort = port
	default:
		return fmt.Errorf("unknown ACL option '%s'", key)
	}

	return nil
}

func normalizeACLAddress(value string) (string, error) {
	if strings.EqualFold(value, "any") {
		return "any", nil
	}
	ip, _, err := net.ParseCIDR(value)
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("expected any or IPv4 CIDR like 192.168.1.10/32")
	}
	return value, nil
}

func normalizeACLProtocol(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "any", "icmp", "tcp", "udp":
		return value, nil
	default:
		return "", fmt.Errorf("invalid proto '%s'; expected any, icmp, tcp, or udp", value)
	}
}

func parseACLPort(value string) (*uint16, error) {
	if strings.EqualFold(value, "any") {
		return nil, nil
	}
	raw, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("expected port 0-65535 or any")
	}
	port := uint16(raw)
	return &port, nil
}

func formatACLPort(port *uint16) string {
	if port == nil {
		return "any"
	}
	return strconv.Itoa(int(*port))
}

func formatACLID(id int) string {
	if id == 0 {
		return "-"
	}
	return strconv.Itoa(id)
}

// handles <router> nat <enable|disable|show|clear> [args...]
func (c *CLI) cmdNAT(node *core.Node, args []string) {
	router, ok := node.Device.(*core.Router)
	if !ok {
		fmt.Printf("[ERROR] Node '%s' is not a Router.\n", node.Name)
		return
	}
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: <router> nat <enable|disable|show|clear>")
		return
	}

	switch strings.ToLower(args[0]) {
	case "enable":
		c.cmdNATEnable(router, args[1:])
	case "disable":
		c.cmdNATDisable(router)
	case "show":
		c.cmdNATShow(router)
	case "clear":
		c.cmdNATClear(router)
	default:
		fmt.Printf("[ERROR] Unknown NAT action '%s'. Use: enable, disable, show, clear.\n", args[0])
	}
}

func (c *CLI) cmdNATEnable(router *core.Router, args []string) {
	if len(args) != 3 {
		fmt.Println("[ERROR] Usage: <router> nat enable <public-ip> <inside-iface-id> <outside-iface-id>")
		return
	}

	publicIP := args[0]
	if net.ParseIP(publicIP).To4() == nil {
		fmt.Printf("[ERROR] Invalid public IP '%s'; expected IPv4 address.\n", publicIP)
		return
	}

	insideID, err := parsePositiveInt(args[1], "inside interface id")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	outsideID, err := parsePositiveInt(args[2], "outside interface id")
	if err != nil {
		fmt.Printf("[ERROR] %v\n", err)
		return
	}
	if insideID == outsideID {
		fmt.Println("[ERROR] inside and outside interface id must be different.")
		return
	}

	if _, ok := router.RouterInterfaces[insideID]; !ok {
		fmt.Printf("[ERROR] Router '%s' has no logical interface %d.\n", router.Name, insideID)
		return
	}
	if _, ok := router.RouterInterfaces[outsideID]; !ok {
		fmt.Printf("[ERROR] Router '%s' has no logical interface %d.\n", router.Name, outsideID)
		return
	}

	router.NATTable = middleboxes.NewNATTable(publicIP, insideID, outsideID)
	fmt.Printf("[OK] NAT enabled on %s: public=%s inside=if%d outside=if%d\n",
		router.Name, publicIP, insideID, outsideID)
}

func (c *CLI) cmdNATDisable(router *core.Router) {
	if router.NATTable == nil {
		fmt.Printf("[NAT] NAT is not enabled on %s.\n", router.Name)
		return
	}
	router.NATTable = nil
	fmt.Printf("[OK] NAT disabled on %s.\n", router.Name)
}

func (c *CLI) cmdNATShow(router *core.Router) {
	if router.NATTable == nil {
		fmt.Printf("[NAT] NAT is not enabled on %s.\n", router.Name)
		return
	}

	nt := router.NATTable
	entries := nt.Entries()

	fmt.Printf("\nNAT Table for %s\n", router.Name)
	fmt.Printf("  Public IP     : %s\n", nt.PublicIP)
	fmt.Printf("  Inside  if-id : %d\n", nt.InsideIfaceID)
	fmt.Printf("  Outside if-id : %d\n", nt.OutsideIfaceID)
	fmt.Println(strings.Repeat("-", 68))
	fmt.Printf("%-6s  %-18s %-10s %-18s %-10s\n",
		"PROTO", "PRIVATE IP", "PRIV PORT", "PUBLIC IP", "PUB PORT")

	if len(entries) == 0 {
		fmt.Println("(empty)")
	} else {
		for _, e := range entries {
			fmt.Printf("%-6s  %-18s %-10d %-18s %-10d\n",
				middleboxes.ProtocolName(e.Protocol),
				e.PrivateIP, e.PrivatePort,
				e.PublicIP, e.PublicPort)
		}
	}
	fmt.Println(strings.Repeat("-", 68))
	fmt.Printf("Total entries: %d\n\n", len(entries))
}

func (c *CLI) cmdNATClear(router *core.Router) {
	if router.NATTable == nil {
		fmt.Printf("[NAT] NAT is not enabled on %s.\n", router.Name)
		return
	}
	router.NATTable.Clear()
	fmt.Printf("[OK] NAT table cleared on %s.\n", router.Name)
}

func (c *CLI) cmdRIP(args []string) {
	if len(args) < 1 {
		fmt.Println("[ERROR] Usage: rip <enable|disable|run|clear|status> ...")
		return
	}

	switch strings.ToLower(args[0]) {
	case "enable":
		target := "all"
		if len(args) > 1 {
			target = args[1]
		}

		if strings.EqualFold(target, "all") {
			count := c.topology.SetRIPEnabledAll(true)
			fmt.Printf("[OK] RIP enabled on %d router(s).\n", count)
			return
		}

		if err := c.topology.SetRIPEnabled(target, true); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		fmt.Printf("[OK] RIP enabled on %s.\n", target)

	case "disable":
		target := "all"
		if len(args) > 1 {
			target = args[1]
		}

		if strings.EqualFold(target, "all") {
			count := c.topology.SetRIPEnabledAll(false)
			fmt.Printf("[OK] RIP disabled on %d router(s).\n", count)
			return
		}

		if err := c.topology.SetRIPEnabled(target, false); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		fmt.Printf("[OK] RIP disabled on %s.\n", target)

	case "run":
		rounds := 0
		if len(args) > 1 {
			v, err := strconv.Atoi(args[1])
			if err != nil || v <= 0 {
				fmt.Println("[ERROR] Usage: rip run [rounds]")
				return
			}
			rounds = v
		}

		if err := c.topology.RunRIP(rounds); err != nil {
			fmt.Printf("[ERROR] %v\n", err)
			return
		}
		fmt.Println("[OK] RIP update complete.")

	case "clear":
		removed := c.topology.ClearRIPRoutes()
		fmt.Printf("[OK] Removed %d RIP route(s).\n", removed)

	case "status":
		c.cmdRIPStatus()

	default:
		fmt.Println("[ERROR] Usage: rip <enable|disable|run|clear|status> ...")
	}
}

func (c *CLI) cmdRIPStatus() {
	statuses := c.topology.RIPStatuses()

	fmt.Println("\nRIP Status")
	if len(statuses) == 0 {
		fmt.Println("  (no routers)")
		fmt.Println()
		return
	}

	fmt.Printf("%-12s | %-8s | %-14s\n", "Router", "Enabled", "Learned Routes")
	fmt.Println(strings.Repeat("-", 41))

	for _, status := range statuses {
		enabled := "no"
		if status.Enabled {
			enabled = "yes"
		}

		fmt.Printf("%-12s | %-8s | %-14d\n",
			status.Router, enabled, status.LearnedRoutes)
	}
	fmt.Println()
}

func (c *CLI) refreshRIPAfterTopologyChange(reason string) {
	hasRIP := false
	for _, status := range c.topology.RIPStatuses() {
		if status.Enabled {
			hasRIP = true
			break
		}
	}

	if !hasRIP {
		return
	}

	fmt.Printf("[RIP] Topology changed after %s; recalculating routes...\n", reason)
	if err := c.topology.RunRIP(0); err != nil {
		fmt.Printf("[RIP] Automatic update failed: %v\n", err)
		return
	}
	fmt.Println("[RIP] Automatic update complete.")
}