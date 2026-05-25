package layer7

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"magi-system/internal/core"
	"magi-system/internal/layer3"
	"magi-system/internal/layer4"
)

const (
	AF_INET     = 2
	SOCK_STREAM = 1
	SOCK_DGRAM  = 2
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

type UDPHandler func(payload []byte, srcIP string, srcPort uint16)

// represents a TCP connection that has completed the three-way handshake on the listener side and is waiting for Accept().
type pendingTCPConn struct {
	socket *layer4.TCPSocket
	remote MagiAddr
}

type MagiSocket struct {
	host         *core.Host
	family       int
	sockType     int
	tcpSocket    *layer4.TCPSocket
	localIP      string
	localPort    uint16
	isBound      bool
	isListening  bool
	isClosed     bool
	isConnected  bool
	ownsPort     bool
	pendingConns chan *pendingTCPConn
	backlog      int
	udpRecvQueue chan *udpDatagram
	udpBound     bool
	udpHandler   UDPHandler
	done         chan struct{}

	mu sync.Mutex
}

// creates a new socket bound to the given Host.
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
		host:         host,
		family:       family,
		sockType:     sockType,
		udpRecvQueue: make(chan *udpDatagram, 256),
		done:         make(chan struct{}),
	}

	return s, nil
}

// returns "TCP" or "UDP" for logging.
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

// assigns a local IP address and port to this socket.
func (s *MagiSocket) Bind(ip string, port uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed {
		return fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.isBound {
		return fmt.Errorf("MagiSocket: socket already bound to %s:%d", s.localIP, s.localPort)
	}

	hostIP := s.cleanHostIP()

	// Allow binding to "0.0.0.0" (any) as well as the host's own IP
	if ip != "0.0.0.0" && ip != hostIP {
		return fmt.Errorf("MagiSocket: cannot bind to %s, host IP is %s", ip, hostIP)
	}

	//cek port availability
	s.host.PortMutex().Lock()
	if s.host.IsPortInUse(port) {
		s.host.PortMutex().Unlock()
		return fmt.Errorf("MagiSocket: port %d already in use", port)
	}
	s.host.ReservePort(port)
	s.host.PortMutex().Unlock()

	s.localIP = hostIP
	s.localPort = port
	s.isBound = true
	s.ownsPort = true

	if s.sockType == SOCK_DGRAM {
		s.installUDPHandler()
	}

	fmt.Printf("[MagiSocket][%s] %s:%d bind OK\n", s.protoLabel(), s.hostName(), s.localPort)
	return nil
}

func (s *MagiSocket) installUDPHandler() {
	s.udpBound = true
	s.host.SetPortHandlerEx(s.localPort, func(payload []byte, srcIP string, srcPort uint16) {
		if s.udpHandler != nil {
			s.udpHandler(payload, srcIP, srcPort)
			return
		}
		dg := &udpDatagram{
			data:   append([]byte(nil), payload...),
			sender: MagiAddr{IP: srcIP, Port: srcPort},
		}
		select {
		case s.udpRecvQueue <- dg:
		default:
			fmt.Printf("[MagiSocket][UDP] %s:%d recv queue full, dropping datagram\n", s.hostName(), s.localPort)
		}
	})
}

func (s *MagiSocket) SetUDPHandler(handler UDPHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.udpHandler = handler
}

func (s *MagiSocket) Listen(backlog int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed {
		return fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_STREAM {
		return fmt.Errorf("MagiSocket: Listen() requires SOCK_STREAM")
	}
	if !s.isBound {
		return fmt.Errorf("MagiSocket: must Bind() before Listen()")
	}
	if s.isListening {
		return fmt.Errorf("MagiSocket: socket already listening")
	}

	if backlog <= 0 {
		backlog = 1
	}
	s.backlog = backlog
	s.pendingConns = make(chan *pendingTCPConn, backlog)

	localIP := s.cleanHostIP()

	var sock *layer4.TCPSocket
	sock = layer4.NewTCPSocket(localIP, s.localPort, func(segment *layer4.TCPSegment) error {
		return layer3.SendTCPPacket(s.host, sock.RemoteIP, segment.SourcePort, segment.DestinationPort, segment)
	})

	if err := sock.Listen(); err != nil {
		return fmt.Errorf("MagiSocket: TCP listen failed: %w", err)
	}

	s.tcpSocket = sock
	s.host.TCPSockets[s.localPort] = sock
	s.isListening = true
	s.installListenerHook()

	fmt.Printf("[MagiSocket][TCP] %s:%d listening (backlog=%d)\n", s.hostName(), s.localPort, backlog)
	return nil
}

// wraps the listener's TCPSocket.SendSegment so that when the 3-way handshake is done, the connection is queued for Accept().
func (s *MagiSocket) installListenerHook() {
	listenerSock := s.tcpSocket

	baseSend := func(remoteIP string, segment *layer4.TCPSegment) error {
		return layer3.SendTCPPacket(s.host, remoteIP, segment.SourcePort, segment.DestinationPort, segment)
	}

	listenerSock.SendSegment = func(segment *layer4.TCPSegment) error {
		remoteIP := listenerSock.RemoteIP
		return baseSend(remoteIP, segment)
	}
	listenerSock.OnStateChange = func(sock *layer4.TCPSocket, _ layer4.TCPState, next layer4.TCPState) {
		if next != layer4.TCPStateEstablished {
			return
		}
		conn := &pendingTCPConn{
			socket: sock,
			remote: MagiAddr{IP: sock.RemoteIP, Port: sock.RemotePort},
		}
		select {
		case s.pendingConns <- conn:
			fmt.Printf("[MagiSocket][TCP] accepted connection from %s:%d\n", sock.RemoteIP, sock.RemotePort)
		default:
			fmt.Printf("[MagiSocket][TCP] %s:%d backlog full, dropping connection from %s:%d\n", s.hostName(), s.localPort, sock.RemoteIP, sock.RemotePort)
		}
	}
}

// waits for and returns the next incoming TCP connection
func (s *MagiSocket) Accept() (*MagiSocket, MagiAddr, error) {
	if s.isClosed {
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_STREAM {
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: Accept() requires SOCK_STREAM")
	}
	if !s.isListening {
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: must Listen() before Accept()")
	}

	select {
	case conn := <-s.pendingConns:
		child := &MagiSocket{
			host:         s.host,
			family:       s.family,
			sockType:     SOCK_STREAM,
			tcpSocket:    conn.socket,
			localIP:      s.localIP,
			localPort:    s.localPort,
			isBound:      true,
			isConnected:  true,
			ownsPort:     false,
			udpRecvQueue: make(chan *udpDatagram, 1),
		}
		return child, conn.remote, nil
	default:
		return nil, MagiAddr{}, nil
	}
}

// create an active TCP connection to a remote address (if the socket is not yet bound, an ephemeral port is assigned)
func (s *MagiSocket) Connect(ip string, port uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed {
		return fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_STREAM {
		return fmt.Errorf("MagiSocket: Connect() requires SOCK_STREAM")
	}
	if s.isConnected {
		return fmt.Errorf("MagiSocket: socket already connected")
	}

	localIP := s.cleanHostIP()

	//auto-bound ephemeral port if not yet bound
	if !s.isBound {
		ephPort := s.host.AllocatePort()
		s.localIP = localIP
		s.localPort = ephPort
		s.isBound = true
		s.ownsPort = true
		fmt.Printf("[MagiSocket][TCP] %s:%d auto-bound ephemeral port\n", s.hostName(), s.localPort)
	}

	sock := layer4.NewTCPSocket(localIP, s.localPort, func(segment *layer4.TCPSegment) error {
		return layer3.SendTCPPacket(s.host, ip, segment.SourcePort, segment.DestinationPort, segment)
	})

	s.host.TCPSockets[s.localPort] = sock
	fmt.Printf("[MagiSocket][TCP] %s:%d connecting to %s:%d\n", s.hostName(), s.localPort, ip, port)

	if err := sock.ActiveOpen(ip, port); err != nil {
		delete(s.host.TCPSockets, s.localPort)
		return fmt.Errorf("MagiSocket: connect failed: %w", err)
	}

	if sock.State != layer4.TCPStateEstablished {
		return fmt.Errorf("MagiSocket: handshake did not reach ESTABLISHED (state=%s)", sock.State)
	}

	s.tcpSocket = sock
	s.isConnected = true

	fmt.Printf("[MagiSocket][TCP] %s:%d connected to %s:%d (ESTABLISHED)\n",
		s.hostName(), s.localPort, ip, port)
	return nil
}

// transmits data over an established TCP connection
func (s *MagiSocket) Send(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed {
		return fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_STREAM {
		return fmt.Errorf("MagiSocket: Send() requires SOCK_STREAM")
	}
	if s.tcpSocket == nil || s.tcpSocket.State != layer4.TCPStateEstablished {
		return fmt.Errorf("MagiSocket: cannot Send(), not ESTABLISHED")
	}

	fmt.Printf("[MagiSocket][TCP] %s -> %s:%d send %d bytes\n", s.hostName(), s.tcpSocket.RemoteIP, s.tcpSocket.RemotePort, len(data))

	return s.tcpSocket.SendData(data)
}

// reads data from the TCP receive buffer.
func (s *MagiSocket) Recv(bufSize int) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed {
		return nil, fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_STREAM {
		return nil, fmt.Errorf("MagiSocket: Recv() requires SOCK_STREAM")
	}
	if s.tcpSocket == nil {
		return nil, fmt.Errorf("MagiSocket: no TCP connection")
	}

	buf := make([]byte, bufSize)
	n, err := s.tcpSocket.Read(buf)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}

	result := make([]byte, n)
	copy(result, buf[:n])

	fmt.Printf("[MagiSocket][TCP] %s:%d recv %d bytes\n", s.hostName(), s.localPort, n)

	return result, nil
}

// sends a UDP datagram to a destination
func (s *MagiSocket) SendTo(data []byte, ip string, port uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed {
		return fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_DGRAM {
		return fmt.Errorf("MagiSocket: SendTo() requires SOCK_DGRAM")
	}

	// Auto-bind ephemeral port if needed
	if !s.isBound {
		ephPort := s.host.AllocatePort()
		s.localIP = s.cleanHostIP()
		s.localPort = ephPort
		s.isBound = true
		s.installUDPHandler()
		fmt.Printf("[MagiSocket][UDP] %s:%d auto-bound ephemeral port\n", s.hostName(), s.localPort)
	}

	fmt.Printf("[MagiSocket][UDP] %s -> %s:%d sendto %d bytes\n",
		s.hostName(), ip, port, len(data))

	return layer3.SendUDPPacket(s.host, ip, s.localPort, port, data)
}

// receives UDP datagram and returns the data along with the sender's address
func (s *MagiSocket) RecvFrom(bufSize int) ([]byte, MagiAddr, error) {
	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_DGRAM {
		s.mu.Unlock()
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: RecvFrom() requires SOCK_DGRAM")
	}
	s.mu.Unlock()

	select {
	case dg := <-s.udpRecvQueue:
		data := dg.data
		if len(data) > bufSize {
			data = data[:bufSize]
		}
		fmt.Printf("[MagiSocket][UDP] %s:%d recvfrom %s %d bytes\n", s.hostName(), s.localPort, dg.sender.String(), len(data))
		return data, dg.sender, nil
	case <-s.done:
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: socket closed while waiting for recv")
	default:
		return nil, MagiAddr{}, nil
	}
}

func (s *MagiSocket) RecvFromTimeout(bufSize int, timeout time.Duration) ([]byte, MagiAddr, error) {
	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: operation on closed socket")
	}
	if s.sockType != SOCK_DGRAM {
		s.mu.Unlock()
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: RecvFromTimeout() requires SOCK_DGRAM")
	}
	s.mu.Unlock()

	select {
	case dg := <-s.udpRecvQueue:
		data := dg.data
		if len(data) > bufSize {
			data = data[:bufSize]
		}
		fmt.Printf("[MagiSocket][UDP] %s:%d recvfrom %s %d bytes\n", s.hostName(), s.localPort, dg.sender.String(), len(data))
		return data, dg.sender, nil
	case <-s.done:
		return nil, MagiAddr{}, fmt.Errorf("MagiSocket: socket closed while waiting for recv")
	case <-time.After(timeout):
		return nil, MagiAddr{}, fmt.Errorf("recvfrom timeout after %v", timeout)
	}
}

// shuts down the socket
func (s *MagiSocket) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isClosed {
		return fmt.Errorf("MagiSocket: operation on closed socket")
	}

	s.isClosed = true
	close(s.done) // unblock any blocked RecvFromTimeout/RecvFrom

	if s.sockType == SOCK_STREAM {
		if s.tcpSocket != nil {
			state := s.tcpSocket.State
			if state == layer4.TCPStateEstablished || state == layer4.TCPStateCloseWait {
				fmt.Printf("[MagiSocket][TCP] %s:%d closing (4-way teardown)\n",
					s.hostName(), s.localPort)
				if err := s.tcpSocket.Close(); err != nil {
					return fmt.Errorf("MagiSocket: TCP close failed: %w", err)
				}
			}
			if s.ownsPort {
				delete(s.host.TCPSockets, s.localPort)
			}
		}
		if s.isBound && s.ownsPort {
			s.host.PortMutex().Lock()
			s.host.ReleasePort(s.localPort)
			s.host.PortMutex().Unlock()
		}
	} else {
		fmt.Printf("[MagiSocket][UDP] %s:%d closing\n", s.hostName(), s.localPort)
		if s.isBound {
			if s.udpBound {
				s.host.RemovePortHandlerEx(s.localPort)
			}
			s.host.PortMutex().Lock()
			s.host.ReleasePort(s.localPort)
			s.host.PortMutex().Unlock()
		}
	}

	return nil
}

// returns the current TCP state for TCP sockets or a generic state string
func (s *MagiSocket) GetState() string {
	if s.tcpSocket != nil {
		return string(s.tcpSocket.State)
	}
	if s.isClosed {
		return "CLOSED"
	}
	return "UNCONNECTED"
}

// returns the locally bound address
func (s *MagiSocket) LocalAddr() MagiAddr {
	return MagiAddr{IP: s.localIP, Port: s.localPort}
}
