package libbox

import (
	"math"
	runtimeDebug "runtime/debug"

	"github.com/sagernet/sing-box/common/conntrack"
)

// SetMemoryLimit tunes Go GC and conntrack for iOS NetworkExtension's 50 MiB
// Jetsam ceiling. Keeping GOMEMLIMIT at 28 MiB with GOGC=40 avoids GC thrashing
// at small heaps while still steering GC smoothly below the ceiling, and a
// 38 MiB physical-footprint threshold leaves 12 MiB headroom for Swift/Mach-O/bbolt.
func SetMemoryLimit(enabled bool) {
	const memoryLimit = 38 * 1024 * 1024
	const memoryLimitGo = 28 * 1024 * 1024
	if enabled {
		runtimeDebug.SetGCPercent(40)
		runtimeDebug.SetMemoryLimit(memoryLimitGo)
		conntrack.KillerEnabled = true
		conntrack.MemoryLimit = memoryLimit
	} else {
		runtimeDebug.SetGCPercent(100)
		runtimeDebug.SetMemoryLimit(math.MaxInt64)
		conntrack.KillerEnabled = false
	}
}

// FreeMemory responds to iOS DispatchSourceMemoryPressure notifications.
// On critical pressure, tracked connections are closed first to release
// socket/gVisor buffers before scavenging pages back to the OS.
func FreeMemory(critical bool) {
	if critical {
		conntrack.Close()
	}
	runtimeDebug.FreeOSMemory()
}
