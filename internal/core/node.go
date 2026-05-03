package core

import (
	"fmt"
	"sort"
	"strconv"
)

type NodeType string

const (
	NodeTypeHost NodeType = "host"
	NodeTypeSwitch NodeType = "switch"
	NodeTypeRouter NodeType = "router"
)

type Node struct {
	Name string
	Type NodeType
	interfaces map[string]*Interface
	Device interface{}
}

func NewNode(name string, nodeType NodeType) *Node {
	return &Node{
		Name: name, 
		Type: nodeType, 
		interfaces: make(map[string]*Interface),
	}
}

func (n *Node) AddInterface(portName string) (*Interface, error) {
	if _, exists := n.interfaces[portName]; exists {
		return nil, fmt.Errorf("node %s already has interface %s", n.Name, portName)
	}
	iface, err := NewInterface(n.Name, portName)
	if err != nil {
		return nil, err
	}
	iface.SetReceiveHandler(n.HandleReceive)
	n.interfaces[portName] = iface
	return iface, nil
}

func (n *Node) AddInterfaceWithMAC(portName, mac string) *Interface {
	iface := NewInterfaceWithMAC(n.Name, portName, mac)
	iface.SetReceiveHandler(n.HandleReceive)
	n.interfaces[portName] = iface
	return iface
}

func (n *Node) NextPortName() string {
	for i := 1; ; i++ {
		name := strconv.Itoa(i)
		if _, exists := n.interfaces[name]; !exists {
			return name
		}
	}
}

func (n *Node) GetInterface(portName string) *Interface {
	return n.interfaces[portName]
}

func (n *Node) Interfaces() []*Interface {
	keys := make([]string, 0, len(n.interfaces))
	for k := range n.interfaces {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*Interface, 0, len(keys))
	for _, k := range keys {
		out = append(out, n.interfaces[k])
	}
	return out
}

func (n *Node) RemoveInterface(portName string) error {
	iface, ok := n.interfaces[portName]
	if !ok {
		return fmt.Errorf("node %s has no interface %s", n.Name, portName)
	}
	if iface.IsConnected() {
		iface.GetLink().Disconnect()
	}
	delete(n.interfaces, portName)
	return nil
}

type DeviceReceiver interface {
	HandleReceive(iface *Interface, data []byte)
}

func (n *Node) HandleReceive(iface *Interface, data []byte) {
	if receiver, ok := n.Device.(DeviceReceiver); ok {
		receiver.HandleReceive(iface, data)
	}
}

func (n *Node) InterfaceCount() int {
	return len(n.interfaces)
}