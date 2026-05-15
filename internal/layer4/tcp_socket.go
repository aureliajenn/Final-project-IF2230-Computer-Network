package layer4

import (
	"errors"
	"fmt"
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
)

type TCPSendFunc func(*TCPSegment) error

type TCPSocket struct {
	LocalIP    string
	RemoteIP   string
	LocalPort  uint16
	RemotePort uint16
	State      TCPState
	SeqNum     uint32
	AckNum     uint32
	WindowSize uint16

	SendSegment TCPSendFunc
}

func NewTCPSocket(localIP string, localPort uint16, send TCPSendFunc) *TCPSocket {
	return &TCPSocket{
		LocalIP:     localIP,
		LocalPort:   localPort,
		State:       TCPStateClosed,
		WindowSize:  DefaultTCPWindowSize,
		SendSegment: send,
	}
}

func (s *TCPSocket) Listen() error {
	if s.State != TCPStateClosed {
		return fmt.Errorf("%w: listen from %s", ErrTCPInvalidState, s.State)
	}
	s.State = TCPStateListen
	return nil
}

func (s *TCPSocket) ActiveOpen(remoteIP string, remotePort uint16) error {
	if s.State != TCPStateClosed {
		return fmt.Errorf("%w: active open from %s", ErrTCPInvalidState, s.State)
	}

	s.RemoteIP = remoteIP
	s.RemotePort = remotePort
	if err := s.send(TCPFlagSYN, nil); err != nil {
		return err
	}
	s.State = TCPStateSynSent
	s.SeqNum++
	return nil
}

func (s *TCPSocket) HandleSegment(segment *TCPSegment) error {
	return s.HandleSegmentFrom("", segment)
}

func (s *TCPSocket) HandleSegmentFrom(remoteIP string, segment *TCPSegment) error {
	if segment == nil {
		return fmt.Errorf("%w: nil segment", ErrTCPUnexpectedSegment)
	}
	if segment.Flags&TCPFlagRST != 0 {
		s.State = TCPStateClosed
		return nil
	}
	if s.LocalPort != 0 && segment.DestinationPort != s.LocalPort {
		return fmt.Errorf("%w: segment for port %d, socket bound to %d",
			ErrTCPUnexpectedSegment, segment.DestinationPort, s.LocalPort)
	}
	if s.State != TCPStateListen && s.RemotePort != 0 && segment.SourcePort != s.RemotePort {
		return fmt.Errorf("%w: segment from port %d, socket connected to %d",
			ErrTCPUnexpectedSegment, segment.SourcePort, s.RemotePort)
	}
	if s.State != TCPStateListen && remoteIP != "" && s.RemoteIP != "" && remoteIP != s.RemoteIP {
		return fmt.Errorf("%w: segment from IP %s, socket connected to %s",
			ErrTCPUnexpectedSegment, remoteIP, s.RemoteIP)
	}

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
		return fmt.Errorf("%w: waiting for local close in %s", ErrTCPUnexpectedSegment, s.State)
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

func (s *TCPSocket) Close() error {
	switch s.State {
	case TCPStateEstablished:
		if err := s.send(TCPFlagFIN|TCPFlagACK, nil); err != nil {
			return err
		}
		s.State = TCPStateFinWait1
		s.SeqNum++
		return nil
	case TCPStateCloseWait:
		if err := s.send(TCPFlagFIN|TCPFlagACK, nil); err != nil {
			return err
		}
		s.State = TCPStateLastAck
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

	if err := s.send(TCPFlagSYN|TCPFlagACK, nil); err != nil {
		return err
	}
	s.State = TCPStateSynReceived
	s.SeqNum++
	return nil
}

func (s *TCPSocket) handleSynSent(segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagSYN) || !hasTCPFlag(segment.Flags, TCPFlagACK) {
		return fmt.Errorf("%w: SYN_SENT expected SYN-ACK", ErrTCPUnexpectedSegment)
	}
	if segment.AcknowledgmentNumber != s.SeqNum {
		return fmt.Errorf("%w: SYN-ACK acknowledges %d, expected %d",
			ErrTCPUnexpectedSegment, segment.AcknowledgmentNumber, s.SeqNum)
	}

	s.AckNum = segment.SequenceNumber + 1
	if err := s.send(TCPFlagACK, nil); err != nil {
		return err
	}
	s.State = TCPStateEstablished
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

	s.State = TCPStateEstablished
	return nil
}

func (s *TCPSocket) handleEstablished(segment *TCPSegment) error {
	if hasTCPFlag(segment.Flags, TCPFlagFIN) {
		return s.acknowledgeFIN(segment, TCPStateCloseWait)
	}
	if len(segment.Payload) > 0 {
		return nil
	}
	return fmt.Errorf("%w: ESTABLISHED expected data or FIN", ErrTCPUnexpectedSegment)
}

func (s *TCPSocket) handleFinWait1(segment *TCPSegment) error {
	ackedFIN := hasTCPFlag(segment.Flags, TCPFlagACK) && segment.AcknowledgmentNumber == s.SeqNum
	hasFIN := hasTCPFlag(segment.Flags, TCPFlagFIN)

	if hasFIN {
		nextState := TCPStateFinWait1
		if ackedFIN {
			nextState = TCPStateTimeWait
		}
		return s.acknowledgeFIN(segment, nextState)
	}
	if ackedFIN {
		s.State = TCPStateFinWait2
		return nil
	}
	return fmt.Errorf("%w: FIN_WAIT_1 expected ACK and/or FIN", ErrTCPUnexpectedSegment)
}

func (s *TCPSocket) handleFinWait2(segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagFIN) {
		return fmt.Errorf("%w: FIN_WAIT_2 expected FIN", ErrTCPUnexpectedSegment)
	}
	return s.acknowledgeFIN(segment, TCPStateTimeWait)
}

func (s *TCPSocket) handleLastAck(segment *TCPSegment) error {
	if !hasTCPFlag(segment.Flags, TCPFlagACK) {
		return fmt.Errorf("%w: LAST_ACK expected ACK", ErrTCPUnexpectedSegment)
	}
	if segment.AcknowledgmentNumber != s.SeqNum {
		return fmt.Errorf("%w: LAST_ACK acknowledges %d, expected %d",
			ErrTCPUnexpectedSegment, segment.AcknowledgmentNumber, s.SeqNum)
	}
	s.State = TCPStateClosed
	return nil
}

func (s *TCPSocket) acknowledgeFIN(segment *TCPSegment, nextState TCPState) error {
	s.AckNum = segment.SequenceNumber + 1
	if err := s.send(TCPFlagACK, nil); err != nil {
		return err
	}
	s.State = nextState
	return nil
}

func (s *TCPSocket) send(flags uint8, payload []byte) error {
	segment := NewTCPSegment(s.LocalPort, s.RemotePort, s.SeqNum, s.AckNum, flags, payload)
	segment.WindowSize = s.WindowSize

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
	return s.SendSegment(segment)
}

func hasTCPFlag(flags, flag uint8) bool {
	return flags&flag != 0
}
