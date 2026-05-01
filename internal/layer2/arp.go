package layer2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

type ARPMessage struct {
	Opcode uint16
	SenderMAC string
	SenderIP string
	TargetMAC string
	TargetIP string
}