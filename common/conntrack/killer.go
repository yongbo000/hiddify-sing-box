package conntrack

import (
	runtimeDebug "runtime/debug"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/memory"
)

var (
	KillerEnabled       bool
	MemoryLimit         uint64
	killerLastCheckNano atomic.Int64
)

func KillerCheck() error {
	if !KillerEnabled {
		return nil
	}
	nowNano := time.Now().UnixNano()
	last := killerLastCheckNano.Load()
	if nowNano-last < int64(time.Second) {
		return nil
	}
	if !killerLastCheckNano.CompareAndSwap(last, nowNano) {
		return nil
	}
	if memory.Total() > MemoryLimit {
		Close()
		go func() {
			time.Sleep(500 * time.Millisecond)
			runtimeDebug.FreeOSMemory()
		}()
		return E.New("out of memory")
	}
	return nil
}
