package layer4

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const DefaultTCPWindowSize uint16 = 65535

type TCPState string

const (
	TCPStateClosed      TCPState = "CLOSED"
	TCPStateListen      TCPState = "LISTEN"
	TCPStateSynSent     TCPState = "SYN_SENT"
	TCPStateSynReceived TCPState = "SYN_RECEIVED"
	TCPStateEstablished TCPState = "ESTABLISHED"
	TCPStateFinWait1    TCPState = "FIN_WAIT_1"
	TCPStateFinWait2    TCPState = "FIN_WAIT_2"
	TCPStateCloseWait   TCPState = "CLOSE_WAIT"
	TCPStateLastAck     TCPState = "LAST_ACK"
	TCPStateTimeWait    TCPState = "TIME_WAIT"
)

var (
	ErrTCPInvalidState          = errors.New("invalid TCP state")
	ErrTCPUnexpectedSegment     = errors.New("unexpected TCP segment")
	ErrTCPDataBeforeEstablished = errors.New("cannot send TCP data before ESTABLISHED")
	ErrTCPChecksumFailed        = errors.New("TCP checksum validation failed")
)

type TCPSendFunc func(*TCPSegment) error
type TCPStateChangeFunc func(*TCPSocket, TCPState, TCPState)

type ReassemblyItem struct {
	Seq  uint32
	Data []byte
}

type TCPSocket struct {
	LocalIP    string
	RemoteIP   string
	LocalPort  uint16
	RemotePort uint16
	State      TCPState
	SeqNum     uint32
	AckNum     uint32
	WindowSize uint16

	SendSegment   TCPSendFunc
	OnStateChange TCPStateChangeFunc

	ReceiveBuffer    []byte
	ReassembleBuffer []*ReassemblyItem
	reassemblyMap    map[uint32][]byte
	ReceivedSeq      uint32
}

func NewTCPSocket(localIP string, localPort uint16, send TCPSendFunc) *TCPSocket {
	return &TCPSocket{
		LocalIP:     localIP,
		LocalPort:   localPort,
		State:       TCPStateClosed,
		WindowSize:  DefaultTCPWindowSize,
		SendSegment: send,

		ReceiveBuffer:    make([]byte, 0),
		ReassembleBuffer: make([]*ReassemblyItem, 0),
		reassemblyMap:    make(map[uint32][]byte),
		ReceivedSeq:      0,
	}
}

func (s *TCPSocket) Listen() error {
	if s.State != TCPStateClosed {
		return fmt.Errorf("%w: listen from %s", ErrTCPInvalidState, s.State)
	}
	s.setState(TCPStateListen, "passive open")
	return nil
}

func (s *TCPSocket) ActiveOpen(remoteIP string, remotePort uint16) error {
	if s.State != TCPStateClosed {
		return fmt.Errorf("%w: active open from %s", ErrTCPInvalidState, s.State)
	}
	s.RemoteIP = remoteIP
	s.RemotePort = remotePort

	s.setState(TCPStateSynSent, "active open, sending SYN")

	syn := NewTCPSegment(s.LocalPort, s.RemotePort, s.SeqNum, s.AckNum, TCPFlagSYN, nil)
	syn.WindowSize = s.WindowSize
	s.SeqNum++

	return s.sendSegment(syn)
}

func (s *TCPSocket) HandleSegment(segment *TCPSegment) error {
	return s.HandleSegmentFrom("", segment)
}

func (s *TCPSocket) HandleSegmentFrom(remoteIP string, segment *TCPSegment) error {
	if segment == nil {
		return fmt.Errorf("%w: nil segment", ErrTCPUnexpectedSegment)
	}

	remote := remoteIP
	if remote == "" {
		remote = s.RemoteIP
	}
	if remote != "" && s.LocalIP != "" {
		if !segment.ValidateChecksum(remote, s.LocalIP) {
			fmt.Printf("[TCP] %s:%d <- %s:%d Checksum FAILED, dropping segment\n",
				s.LocalIP, s.LocalPort, remote, segment.SourcePort)
			return ErrTCPChecksumFailed
		}
	}

	if segment.Flags&TCPFlagRST != 0 {
		s.setState(TCPStateClosed, "received RST")
		return nil
	}
	if s.LocalPort != 0 && segment.DestinationPort != s.LocalPort {
		return fmt.Errorf("%w: segment for port %d, socket bound to %d",
			ErrTCPUnexpectedSegment, segment.DestinationPort, s.LocalPort)
	}
	if s.State != TCPStateListen && s.State != TCPStateCloseWait && s.RemotePort != 0 && segment.SourcePort != s.RemotePort {
		return fmt.Errorf("%w: segment from port %d, socket connected to %d",
			ErrTCPUnexpectedSegment, segment.SourcePort, s.RemotePort)
	}
	if s.State != TCPStateListen && remoteIP != "" && s.RemoteIP != "" && remoteIP != s.RemoteIP {
		return fmt.Errorf("%w: segment from IP %s, socket connected to %s",
			ErrTCPUnexpectedSegment, remoteIP, s.RemoteIP)
	}

	s.logReceive(remote, segment)

	switch s.State {
	case TCPStateListen:
		return s.handleListen(remoteIP, segment)
	case TCPStateSynSent:
		return s.handleSynSent(segment)
	case TCPStateSynReceived:
		return s.handleSynReceived(segment)
	case TCPStateEstablished:
		return s.handleEstablished(segment)
	case TCPStateFinWait1:
		return s.handleFinWait1(segment)
	case TCPStateFinWait2:
		return s.handleFinWait2(segment)
	case TCPStateCloseWait:
		return s.handleCloseWait(remoteIP, segment)
	case TCPStateLastAck:
		return s.handleLastAck(segment)
	case TCPStateTimeWait:
		return nil
	case TCPStateClosed:
		return fmt.Errorf("%w: socket is CLOSED", ErrTCPInvalidState)
	default:
		return fmt.Errorf("%w: unknown state %s", ErrTCPInvalidState, s.State)
	}
}

func (s *TCPSocket) SendData(payload []byte) error {
	if s.State != TCPStateEstablished {
		return ErrTCPDataBeforeEstablished
	}
	if len(payload) == 0 {
		return nil
	}

	if err := s.send(TCPFlagPSH|TCPFlagACK, payload); err != nil {
		return err
	}
	s.SeqNum += uint32(len(payload))
	return nil
}

func (s *TCPSocket) Read(b []byte) (int, error) {
	if len(s.ReceiveBuffer) == 0 {
		return 0, nil
	}
	n := copy(b, s.ReceiveBuffer)
	s.ReceiveBuffer = s.ReceiveBuffer[n:]
	return n, nil
}

func (s *TCPSocket) Close() error {
	switch s.State {
	case TCPStateEstablished:
		if err := s.send(TCPFlagFIN|TCPFlagACK, nil); err != nil {
			return err
		}
		s.setState(TCPStateFinWait1, "local close, sent FIN")
		s.SeqNum++
		return nil
	case TCPStateCloseWait:
		if err := s.send(TCPFlagFIN|TCPFlagACK, nil); err != nil {
			return err
		}
		s.setState(TCPStateLastAck, "local close, sent FIN")
		s.SeqNum++
		return nil
	default:
		return fmt.Errorf("%w: close from %s", ErrTCPInvalidState, s.State)
	}
}

func (s *TCPSocket) handleListen(remoteIP string, segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagSYN) || hasTCPFlag(segment.Flags, TCPFlagACK) {
		return fmt.Errorf("%w: LISTEN expected SYN", ErrTCPUnexpectedSegment)
	}

	if remoteIP != "" {
		s.RemoteIP = remoteIP
	}
	s.RemotePort = segment.SourcePort
	s.AckNum = segment.SequenceNumber + 1
	s.ReceivedSeq = s.AckNum

	sentSeq := s.SeqNum
	s.setState(TCPStateSynReceived, "received SYN, sending SYN-ACK")
	s.SeqNum++

	synack := NewTCPSegment(s.LocalPort, s.RemotePort, sentSeq, s.AckNum, TCPFlagSYN|TCPFlagACK, nil)
	synack.WindowSize = s.WindowSize
	if s.LocalIP != "" && s.RemoteIP != "" {
		cs, err := synack.CalculateChecksum(s.LocalIP, s.RemoteIP)
		if err != nil {
			return err
		}
		synack.Checksum = cs
	}
	if s.SendSegment != nil {
		if err := s.SendSegment(synack); err != nil {
			return err
		}
	}
	return nil
}

func (s *TCPSocket) handleSynSent(segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagSYN) || !hasTCPFlag(segment.Flags, TCPFlagACK) {
		return fmt.Errorf("%w: SYN_SENT expected SYN-ACK", ErrTCPUnexpectedSegment)
	}
	if segment.AcknowledgmentNumber != s.SeqNum && segment.AcknowledgmentNumber != s.SeqNum+1 {
		return fmt.Errorf("%w: SYN-ACK acknowledges %d, expected %d or %d",
			ErrTCPUnexpectedSegment, segment.AcknowledgmentNumber, s.SeqNum, s.SeqNum+1)
	}

	s.AckNum = segment.SequenceNumber + 1
	s.ReceivedSeq = s.AckNum

	s.setState(TCPStateEstablished, "received SYN-ACK, sending final ACK")

	if err := s.send(TCPFlagACK, nil); err != nil {
		return err
	}
	return nil
}

func (s *TCPSocket) handleSynReceived(segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagACK) || hasTCPFlag(segment.Flags, TCPFlagSYN) {
		return fmt.Errorf("%w: SYN_RECEIVED expected final ACK", ErrTCPUnexpectedSegment)
	}
	if segment.AcknowledgmentNumber != s.SeqNum {
		return fmt.Errorf("%w: final ACK acknowledges %d, expected %d",
			ErrTCPUnexpectedSegment, segment.AcknowledgmentNumber, s.SeqNum)
	}

	s.setState(TCPStateEstablished, "received final ACK")
	return nil
}

func (s *TCPSocket) handleEstablished(segment *TCPSegment) error {
	// Pure ACKs (in response to our sent data) are expected - ignore them
	if len(segment.Payload) == 0 && !hasTCPFlag(segment.Flags, TCPFlagFIN) {
		return nil
	}

	// === HANDLE FIN ===
	if hasTCPFlag(segment.Flags, TCPFlagFIN) {
		if len(segment.Payload) > 0 {
			s.bufferData(segment)
		}
		s.AckNum = segment.SequenceNumber + 1
		s.ReceivedSeq = s.AckNum
		if err := s.send(TCPFlagACK, nil); err != nil {
			return err
		}
		s.setState(TCPStateCloseWait, "received FIN, sent ACK")
		return nil
	}

	// === HANDLE DATA (PSH) ===
	if len(segment.Payload) > 0 {
		s.bufferData(segment)
		return s.sendACK()
	}

	return fmt.Errorf("%w: ESTABLISHED expected data or FIN", ErrTCPUnexpectedSegment)
}

func (s *TCPSocket) bufferData(segment *TCPSegment) {
	seq := segment.SequenceNumber
	data := segment.Payload
	end := seq + uint32(len(data))

	if end <= s.ReceivedSeq {
		fmt.Printf("[TCP] %s:%d ReceiveBuffer: duplicate segment (seq=%d, len=%d, ReceivedSeq=%d), dropped\n",
			s.LocalIP, s.LocalPort, seq, len(data), s.ReceivedSeq)
		return
	}

	if seq < s.ReceivedSeq {
		offset := s.ReceivedSeq - seq
		data = data[offset:]
		seq = s.ReceivedSeq
		fmt.Printf("[TCP] %s:%d ReceiveBuffer: partial overlap trimmed (new seq=%d, len=%d)\n",
			s.LocalIP, s.LocalPort, seq, len(data))
	}

	if seq == s.ReceivedSeq {
		s.ReceiveBuffer = append(s.ReceiveBuffer, data...)
		s.ReceivedSeq = end

		fmt.Printf("[TCP] %s:%d ReceiveBuffer: appended %d bytes in-order (ReceivedSeq now %d, buffer %d bytes)\n",
			s.LocalIP, s.LocalPort, len(data), s.ReceivedSeq, len(s.ReceiveBuffer))

		s.flushReassemblyBuffer()
		return
	}

	if seq > s.ReceivedSeq {
		fmt.Printf("[TCP] %s:%d ReceiveBuffer: out-of-order segment (seq=%d, expected=%d), queued for reassembly\n",
			s.LocalIP, s.LocalPort, seq, s.ReceivedSeq)

		// O(1) duplicate check via map
		if _, exists := s.reassemblyMap[seq]; exists {
			fmt.Printf("[TCP] %s:%d ReceiveBuffer: duplicate out-of-order (seq=%d), dropped\n",
				s.LocalIP, s.LocalPort, seq)
			return
		}

		s.reassemblyMap[seq] = data
		s.ReassembleBuffer = append(s.ReassembleBuffer, &ReassemblyItem{
			Seq:  seq,
			Data: data,
		})

		sort.Slice(s.ReassembleBuffer, func(i, j int) bool {
			return s.ReassembleBuffer[i].Seq < s.ReassembleBuffer[j].Seq
		})
	}
}

func (s *TCPSocket) flushReassemblyBuffer() {
	for {
		data, ok := s.reassemblyMap[s.ReceivedSeq]
		if !ok {
			break
		}
		s.ReceiveBuffer = append(s.ReceiveBuffer, data...)
		delete(s.reassemblyMap, s.ReceivedSeq)
		s.ReceivedSeq += uint32(len(data))

		fmt.Printf("[TCP] %s:%d ReceiveBuffer: flushed reassembled segment (seq=%d, %d bytes, ReceivedSeq now %d)\n",
			s.LocalIP, s.LocalPort, s.ReceivedSeq-uint32(len(data)), len(data), s.ReceivedSeq)

		// Keep slice in sync for backward compat (tests check len)
		for i, item := range s.ReassembleBuffer {
			if item.Seq == s.ReceivedSeq-uint32(len(data)) {
				s.ReassembleBuffer = append(s.ReassembleBuffer[:i], s.ReassembleBuffer[i+1:]...)
				break
			}
		}
	}
}

func (s *TCPSocket) sendACK() error {
	s.AckNum = s.ReceivedSeq
	ack := NewTCPSegment(s.LocalPort, s.RemotePort, s.SeqNum, s.AckNum, TCPFlagACK, nil)
	ack.WindowSize = s.WindowSize

	if s.LocalIP != "" && s.RemoteIP != "" {
		checksum, err := ack.CalculateChecksum(s.LocalIP, s.RemoteIP)
		if err != nil {
			return err
		}
		ack.Checksum = checksum
	}

	if s.SendSegment != nil {
		fmt.Printf("[TCP] %s:%d SendACK: ack=%d\n", s.LocalIP, s.LocalPort, s.AckNum)
		return s.SendSegment(ack)
	}
	return nil
}

func (s *TCPSocket) handleFinWait1(segment *TCPSegment) error {
	ackedFIN := hasTCPFlag(segment.Flags, TCPFlagACK) && segment.AcknowledgmentNumber == s.SeqNum
	hasFIN := hasTCPFlag(segment.Flags, TCPFlagFIN)

	if hasFIN {
		nextState := TCPStateFinWait1
		if ackedFIN {
			nextState = TCPStateTimeWait
		}
		if len(segment.Payload) > 0 {
			s.bufferData(segment)
		}
		return s.acknowledgeFIN(segment, nextState)
	}
	if ackedFIN {
		s.setState(TCPStateFinWait2, "FIN acknowledged")
		return nil
	}
	return fmt.Errorf("%w: FIN_WAIT_1 expected ACK and/or FIN", ErrTCPUnexpectedSegment)
}

func (s *TCPSocket) handleFinWait2(segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagFIN) {
		return fmt.Errorf("%w: FIN_WAIT_2 expected FIN", ErrTCPUnexpectedSegment)
	}
	if len(segment.Payload) > 0 {
		s.bufferData(segment)
	}
	return s.acknowledgeFIN(segment, TCPStateTimeWait)
}

func (s *TCPSocket) handleCloseWait(remoteIP string, segment *TCPSegment) error {
	if segment.Flags&TCPFlagSYN != 0 && segment.Flags&TCPFlagACK == 0 {
		fmt.Printf("[TCP] %s:%d Received new SYN while in CLOSE_WAIT, resetting to LISTEN\n",
			s.LocalIP, s.LocalPort)
		sendCb := s.SendSegment
		s.setState(TCPStateClosed, "reset listener for new SYN")
		s.RemoteIP = ""
		s.RemotePort = 0
		s.SeqNum = 0
		s.AckNum = 0
		s.ReceivedSeq = 0
		s.ReceiveBuffer = make([]byte, 0)
		s.ReassembleBuffer = make([]*ReassemblyItem, 0)
		s.reassemblyMap = make(map[uint32][]byte)
		s.SendSegment = sendCb
		s.setState(TCPStateListen, "ready for new SYN")
		return s.handleListen(remoteIP, segment)
	}
	return fmt.Errorf("%w: waiting for local close in %s", ErrTCPUnexpectedSegment, s.State)
}

func (s *TCPSocket) handleLastAck(segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagACK) {
		return fmt.Errorf("%w: LAST_ACK expected ACK", ErrTCPUnexpectedSegment)
	}
	if segment.AcknowledgmentNumber != s.SeqNum {
		return fmt.Errorf("%w: LAST_ACK acknowledges %d, expected %d",
			ErrTCPUnexpectedSegment, segment.AcknowledgmentNumber, s.SeqNum)
	}
	s.setState(TCPStateClosed, "final ACK received")
	return nil
}

func (s *TCPSocket) acknowledgeFIN(segment *TCPSegment, nextState TCPState) error {
	s.AckNum = segment.SequenceNumber + 1
	if err := s.send(TCPFlagACK, nil); err != nil {
		return err
	}
	s.setState(nextState, "received FIN, sent ACK")
	return nil
}
func (s *TCPSocket) send(flags uint8, payload []byte) error {
	segment := NewTCPSegment(s.LocalPort, s.RemotePort, s.SeqNum, s.AckNum, flags, payload)
	segment.WindowSize = s.WindowSize

	return s.sendSegment(segment)
}

func (s *TCPSocket) sendSegment(segment *TCPSegment) error {
	if s.LocalIP != "" && s.RemoteIP != "" {
		checksum, err := segment.CalculateChecksum(s.LocalIP, s.RemoteIP)
		if err != nil {
			return err
		}
		segment.Checksum = checksum
	}

	if s.SendSegment == nil {
		return nil
	}
	fmt.Printf("[TCP] %s:%d -> %s:%d flags=%s seq=%d ack=%d len=%d\n",
		s.LocalIP, s.LocalPort, s.RemoteIP, s.RemotePort,
		tcpFlagsString(segment.Flags), segment.SequenceNumber,
		segment.AcknowledgmentNumber, len(segment.Payload))
	return s.SendSegment(segment)
}

func hasTCPFlag(flags, flag uint8) bool {
	return flags&flag != 0
}

func (s *TCPSocket) setState(next TCPState, reason string) {
	if s.State == next {
		return
	}
	prev := s.State
	if reason != "" {
		fmt.Printf("[TCP] %s:%d state %s -> %s (%s)\n",
			s.LocalIP, s.LocalPort, s.State, next, reason)
	} else {
		fmt.Printf("[TCP] %s:%d state %s -> %s\n",
			s.LocalIP, s.LocalPort, s.State, next)
	}
	s.State = next
	if s.OnStateChange != nil {
		s.OnStateChange(s, prev, next)
	}
}

func (s *TCPSocket) logReceive(remoteIP string, segment *TCPSegment) {
	if remoteIP == "" {
		remoteIP = "unknown"
	}
	fmt.Printf("[TCP] %s:%d <- %s:%d flags=%s seq=%d ack=%d len=%d\n",
		s.LocalIP, s.LocalPort, remoteIP, segment.SourcePort,
		tcpFlagsString(segment.Flags), segment.SequenceNumber,
		segment.AcknowledgmentNumber, len(segment.Payload))
}

func tcpFlagsString(flags uint8) string {
	names := make([]string, 0, 5)
	if hasTCPFlag(flags, TCPFlagSYN) {
		names = append(names, "SYN")
	}
	if hasTCPFlag(flags, TCPFlagACK) {
		names = append(names, "ACK")
	}
	if hasTCPFlag(flags, TCPFlagPSH) {
		names = append(names, "PSH")
	}
	if hasTCPFlag(flags, TCPFlagFIN) {
		names = append(names, "FIN")
	}
	if hasTCPFlag(flags, TCPFlagRST) {
		names = append(names, "RST")
	}
	if len(names) == 0 {
		return "NONE"
	}
	return strings.Join(names, "|")
}
