package core

import (
	"fmt"
	"time"
)

type Link struct {
	EndpointA *Interface
	EndpointB *Interface
	DelayMs   int
}

func NewLink(ifaceA, ifaceB *Interface, delayMs int) (*Link, error) {
	if ifaceA == nil || ifaceB == nil {
		return nil, fmt.Errorf("link endpoints must not be nil")
	}
	if ifaceA == ifaceB {
		return nil, fmt.Errorf("cannot link an interface to itself")
	}
	if delayMs < 0 {
		return nil, fmt.Errorf("link delay must be non-negative")
	}
	if ifaceA.IsConnected() {
		return nil, fmt.Errorf("interface %s is already connected", ifaceA.FullName())
	}
	if ifaceB.IsConnected() {
		return nil, fmt.Errorf("interface %s is already connected", ifaceB.FullName())
	}

	l := &Link{
		EndpointA: ifaceA,
		EndpointB: ifaceB,
		DelayMs:   delayMs,
	}
	ifaceA.setLink(l)
	ifaceB.setLink(l)
	return l, nil
}

func (l *Link) Transmit(senderIface *Interface, data []byte) error {
	var receiver *Interface
	switch senderIface {
	case l.EndpointA:
		receiver = l.EndpointB
	case l.EndpointB:
		receiver = l.EndpointA
	default:
		return fmt.Errorf("interface %s is not an endpoint of this link", senderIface.FullName())
	}

	buf := make([]byte, len(data))
	copy(buf, data)

	if l.DelayMs > 0 {
		time.Sleep(time.Duration(l.DelayMs) * time.Millisecond)
	}

	receiver.Receive(buf)
	return nil
}

func (l *Link) Disconnect() {
	if l.EndpointA != nil {
		l.EndpointA.setLink(nil)
	}
	if l.EndpointB != nil {
		l.EndpointB.setLink(nil)
	}
	l.EndpointA = nil
	l.EndpointB = nil
}

func (l *Link) String() string {
	if l.EndpointA == nil || l.EndpointB == nil {
		return "<disconnected link>"
	}
	return fmt.Sprintf("%s <--[%dms]--> %s",
		l.EndpointA.FullName(), l.DelayMs, l.EndpointB.FullName())
}
