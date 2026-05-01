package core

import (
	"crypto/rand"
	"fmt"
)

type Interface struct {
	Name string
	MAC string
	OwnerName string
	link *Link
	receiveHandler func(*Interface, []byte)
}

func NewInterface(ownerName, portName string) (*Interface, error) {
	mac, err := generateMAC()
	if err != nil {
		return nil, fmt.Errorf("generate MAC for %s:%s: %w", ownerName, portName, err)
	}
	return &Interface{Name: portName, MAC: mac, OwnerName: ownerName}, nil
}

func NewInterfaceWithMAC(ownerName, portName, mac string) *Interface {
	return &Interface{Name: portName, MAC: mac, OwnerName: ownerName}
}
 
func (iface *Interface) Send(data []byte) error {
	if iface.link == nil {
		return fmt.Errorf("interface %s:%s is not connected to any link",
			iface.OwnerName, iface.Name)
	}
	return iface.link.Transmit(iface, data)
}

func (iface *Interface) Receive(data []byte) {
	if iface.receiveHandler != nil {
		iface.receiveHandler(iface, data)
	}
}

func (iface *Interface) SetReceiveHandler(fn func(*Interface, []byte)) {
	iface.receiveHandler = fn
}

func (iface *Interface) GetLink() *Link { 
	return iface.link 
}

func (iface *Interface) setLink(l *Link) { 
	iface.link = l 
}

func (iface *Interface) IsConnected() bool { 
	return iface.link != nil 
}

func (iface *Interface) FullName() string {
	return fmt.Sprintf("%s:%s", iface.OwnerName, iface.Name)
}

func generateMAC() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[0] = (b[0] & 0xfe) | 0x02 // unicast (bit0=0) + locally administered (bit1=1)
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		b[0], b[1], b[2], b[3], b[4], b[5]), nil
}