package layer3

import (
	"sync"
	"time"

	"magi-system/internal/core"
)

type TraceResult struct {
	Seq       uint16
	SourceIP  string
	Reached   bool
	Unreach   bool
	RTT       time.Duration
}

var traceMu sync.Mutex
var traceResults = map[*core.Host]map[uint16]TraceResult{}

func BeginTraceProbe(h *core.Host, seq uint16) {
	traceMu.Lock()
	defer traceMu.Unlock()

	if traceResults[h] == nil {
		traceResults[h] = map[uint16]TraceResult{}
	}
	delete(traceResults[h], seq)
}

func StoreTraceResult(h *core.Host, result TraceResult) {
	traceMu.Lock()
	defer traceMu.Unlock()

	if traceResults[h] == nil {
		traceResults[h] = map[uint16]TraceResult{}
	}
	traceResults[h][result.Seq] = result
}

func GetTraceResult(h *core.Host, seq uint16) (TraceResult, bool) {
	traceMu.Lock()
	defer traceMu.Unlock()

	results := traceResults[h]
	if results == nil {
		return TraceResult{}, false
	}
	result, ok := results[seq]
	return result, ok
}