package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"magi-system/internal/core"
)


type TopologyFile struct {
	Hosts []HostConfig `json:"hosts"`
	Switches []SwitchConfig `json:"switches"`
	Routers []RouterConfig `json:"routers"`
	Links []LinkConfig `json:"links"`
}

type HostConfig struct {
	Name string `json:"name"`
	IPAddress string `json:"ip_address,omitempty"`
	DefaultGateway string `json:"default_gateway,omitempty"`
}

type SwitchConfig struct {
	Name string `json:"name"`
	NumPorts int `json:"num_ports,omitempty"`
	VLANs []VLANConfig `json:"vlans,omitempty"`
}

type VLANConfig struct {
	Port int `json:"port"`
	Mode string `json:"mode"`
	VLANID int `json:"vlan_id,omitempty"`
}

type RouterConfig struct {
	Name string `json:"name"`
	Interfaces []RouterIfaceCfg `json:"interfaces,omitempty"`
	RoutingTable []RoutingEntryCfg `json:"routing_table,omitempty"`
}

type RouterIfaceCfg struct {
	Port int `json:"port"`
	IPAddress string `json:"ip_address,omitempty"`
}

type RoutingEntryCfg struct {
	Destination string `json:"destination"`
	NextHop string `json:"next_hop"`
	Interface int `json:"interface"`
}

type LinkConfig struct {
	Endpoints [2]string `json:"endpoints"`
	Delay int `json:"delay"`
}


type Topology struct {
	nodes map[string]*core.Node
	links []*core.Link
}

func NewTopology() *Topology {
	return &Topology{nodes: make(map[string]*core.Node)}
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

func (t *Topology) NodeCount() int { return len(t.nodes) }


func (t *Topology) Connect(endpointA, endpointB string, delayMs int) (*core.Link, error) {
	ifaceA, err := t.resolveOrCreateInterface(endpointA)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s: %w", endpointA, err)
	}
	ifaceB, err := t.resolveOrCreateInterface(endpointB)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s: %w", endpointB, err)
	}
	link, err := core.NewLink(ifaceA, ifaceB, delayMs)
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
	filtered := t.links[:0]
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
	nodeName, portName, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	n := t.GetNode(nodeName)
	if n == nil {
		return nil, fmt.Errorf("node '%s' not found", nodeName)
	}
	if iface := n.GetInterface(portName); iface != nil {
		return iface, nil
	}
	return n.AddInterface(portName)
}

func parseEndpoint(endpoint string) (nodeName, portName string, err error) {
	parts := strings.SplitN(endpoint, ":", 2)
	switch len(parts) {
	case 1:
		return parts[0], "1", nil
	case 2:
		if parts[0] == "" || parts[1] == "" {
			return "", "", fmt.Errorf("invalid endpoint '%s'", endpoint)
		}
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("invalid endpoint '%s'", endpoint)
}

func (t *Topology) Save(path string) error {
	tf := &TopologyFile{}
	for _, n := range t.Nodes() {
		switch n.Type {
		case core.NodeTypeHost:
			tf.Hosts = append(tf.Hosts, HostConfig{Name: n.Name})
		case core.NodeTypeSwitch:
			tf.Switches = append(tf.Switches, SwitchConfig{Name: n.Name})
		case core.NodeTypeRouter:
			tf.Routers = append(tf.Routers, RouterConfig{Name: n.Name})
		}
	}
	for _, link := range t.links {
		if link.EndpointA == nil || link.EndpointB == nil {
			continue
		}
		tf.Links = append(tf.Links, LinkConfig{
			Endpoints: [2]string{link.EndpointA.FullName(), link.EndpointB.FullName()},
			Delay:     link.DelayMs,
		})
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
		if err := t.AddNode(core.NewNode(cfg.Name, core.NodeTypeHost)); err != nil {
			return err
		}
	}
	for _, cfg := range tf.Switches {
		if err := t.AddNode(core.NewNode(cfg.Name, core.NodeTypeSwitch)); err != nil {
			return err
		}
	}
	for _, cfg := range tf.Routers {
		n := core.NewNode(cfg.Name, core.NodeTypeRouter)
		for _, ifcfg := range cfg.Interfaces {
			portName := fmt.Sprintf("%d", ifcfg.Port)
			if _, err := n.AddInterface(portName); err != nil {
				return fmt.Errorf("router %s iface %s: %w", cfg.Name, portName, err)
			}
		}
		if err := t.AddNode(n); err != nil {
			return err
		}
	}
	for i, lcfg := range tf.Links {
		if _, err := t.Connect(lcfg.Endpoints[0], lcfg.Endpoints[1], lcfg.Delay); err != nil {
			return fmt.Errorf("link[%d]: %w", i, err)
		}
	}
	return nil
}

func sortStrings(ss []string) {
	for i := 1; i < len(ss); i++ {
		for j := i; j > 0 && ss[j] < ss[j-1]; j-- {
			ss[j], ss[j-1] = ss[j-1], ss[j]
		}
	}
}