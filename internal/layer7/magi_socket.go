package layer7

import (
	"fmt"
	"strings"
	"sync"

	"magi-system/internal/core"
	"magi-system/internal/layer4"
)

const (
	AF_INET = 2
	SOCK_STREAM = 1
	SOCK_DGRAM = 2
)

type MagiAddr struct {
	IP   string
	Port uint16
}

func (a MagiAddr) String() string {
	return fmt.Sprintf("%s:%d", a.IP, a.Port)
}

type udpDatagram struct {
	data   []byte
	sender MagiAddr
}

//represents a TCP connection that has completed the three-way handshake on the listener side and is waiting for Accept().
type pendingTCPConn struct {
	socket *layer4.TCPSocket
	remote MagiAddr
}

type MagiSocket struct {
	host *core.Host
	family int
	sockType int
	tcpSocket *layer4.TCPSocket
	localIP   string
	localPort uint16
	isBound     bool
	isListening bool
	isClosed    bool
	isConnected bool
	pendingConns chan *pendingTCPConn
	backlog      int
	udpRecvQueue chan *udpDatagram
	udpBound     bool

	mu sync.Mutex
}

//creates a new socket bound to the given Host.
func NewMagiSocket(host *core.Host, family int, sockType int) (*MagiSocket, error) {
	if host == nil {
		return nil, fmt.Errorf("MagiSocket: host must not be nil")
	}
	if family != AF_INET {
		return nil, fmt.Errorf("MagiSocket: unsupported address family %d", family)
	}
	if sockType != SOCK_STREAM && sockType != SOCK_DGRAM {
		return nil, fmt.Errorf("MagiSocket: unsupported socket type %d", sockType)
	}

	s := &MagiSocket{
		host: host,
		family: family,
		sockType: sockType,
		udpRecvQueue: make(chan *udpDatagram, 256),
	}

	return s, nil
}

//returns "TCP" or "UDP" for logging.
func (s *MagiSocket) protoLabel() string {
	if s.sockType == SOCK_STREAM {
		return "TCP"
	}
	return "UDP"
}

// returns the owning host's name for logging.
func (s *MagiSocket) hostName() string {
	return s.host.Name
}

// returns the host IP without CIDR suffix.
func (s *MagiSocket) cleanHostIP() string {
	return strings.Split(s.host.IPAddress, "/")[0]
}