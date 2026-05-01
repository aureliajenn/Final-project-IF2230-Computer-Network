package core

type Packet interface {
	ToBytes() []byte
	FromBytes(data []byte) error
}

type RawPacket struct {
	Payload []byte
}

func (p *RawPacket) ToBytes() []byte {
	out := make([]byte, len(p.Payload))
	copy(out, p.Payload)
	return out
}

func (p *RawPacket) FromBytes(data []byte) error {
	p.Payload = make([]byte, len(data))
	copy(p.Payload, data)
	return nil
}