package app

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Container memory pressure sampling and the runtime memory limit.
//
// The connection admission limiter refuses new public connections while the
// container is close to its cgroup memory limit, so new work stops before the
// kernel OOM-kills the process. The Go runtime memory limit is also lowered to
// the same container limit so garbage collection works harder first. Both read
// the cgroup v2 files the dashboard already reports; cgroup v1 paths are a
// fallback. When no finite container limit is readable, neither guard acts.

const (
	cgroupV2MemoryMaxPath     = "/sys/fs/cgroup/memory.max"
	cgroupV2MemoryCurrentPath = "/sys/fs/cgroup/memory.current"
	cgroupV1MemoryMaxPath     = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
	cgroupV1MemoryCurrentPath = "/sys/fs/cgroup/memory/memory.usage_in_bytes"
	// cgroupUnlimited ranks values at or above this as no limit (cgroup v1
	// reports unlimited as a value near 2^63).
	cgroupUnlimited           = uint64(1) << 60
	memoryPressureHighPercent = 90
	memoryPressureLowPercent  = 85
	runtimeMemoryLimitPercent = 85
	memorySampleInterval      = 100 * time.Millisecond
)

// memoryPressureSampler caches the container memory reading and tracks the
// pressure state with hysteresis: it engages at 90% of the limit and clears
// only below 85%, so a value hovering at the line does not flap connections.
type memoryPressureSampler struct {
	mu        sync.Mutex
	read      func() (used, limit uint64, ok bool)
	sampledAt time.Time
	used      uint64
	limit     uint64
	known     bool
	active    bool
}

func (s *memoryPressureSampler) sample() (used, limit uint64, ok, active bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.sampledAt.IsZero() && now.Sub(s.sampledAt) < memorySampleInterval {
		return s.used, s.limit, s.known, s.active
	}
	read := s.read
	if read == nil {
		s.used, s.limit, s.known, s.active = 0, 0, false, false
		return 0, 0, false, false
	}
	used, limit, ok = read()
	s.sampledAt = now
	if !ok {
		s.used, s.limit, s.known, s.active = 0, 0, false, false
		return 0, 0, false, false
	}
	s.used, s.limit, s.known = used, limit, true
	s.active = s.nextPressure(used, limit)
	return s.used, s.limit, true, s.active
}

func (s *memoryPressureSampler) nextPressure(used, limit uint64) bool {
	if limit == 0 {
		return false
	}
	high := limit - limit/10
	low := limit - (limit*(100-memoryPressureLowPercent))/100
	if s.active {
		return used >= low
	}
	return used >= high
}

func parseCgroupMemoryLimit(raw string) (uint64, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || value == "max" {
		return 0, false
	}
	limit, err := strconv.ParseUint(value, 10, 64)
	if err != nil || limit == 0 || limit >= cgroupUnlimited {
		return 0, false
	}
	return limit, true
}

func readContainerMemoryAt(limitPath, currentPath string) (used, limit uint64, ok bool) {
	//nolint:gosec // paths are fixed cgroup files; tests pass temporary files.
	limitRaw, err := os.ReadFile(limitPath)
	if err != nil {
		return 0, 0, false
	}
	limit, ok = parseCgroupMemoryLimit(string(limitRaw))
	if !ok {
		return 0, 0, false
	}
	//nolint:gosec // paths are fixed cgroup files; tests pass temporary files.
	usedRaw, err := os.ReadFile(currentPath)
	if err != nil {
		return 0, 0, false
	}
	used, err = strconv.ParseUint(strings.TrimSpace(string(usedRaw)), 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return used, limit, true
}

func readContainerMemory() (used, limit uint64, ok bool) {
	if used, limit, ok = readContainerMemoryAt(cgroupV2MemoryMaxPath, cgroupV2MemoryCurrentPath); ok {
		return used, limit, true
	}
	return readContainerMemoryAt(cgroupV1MemoryMaxPath, cgroupV1MemoryCurrentPath)
}

// runtimeMemoryLimitTarget returns the Go runtime memory limit for a container
// limit: 85% of it, leaving the rest for the kernel, page cache and the small
// allocations made while shutting down.
func runtimeMemoryLimitTarget(limit uint64) (int64, bool) {
	if limit == 0 || limit >= cgroupUnlimited {
		return 0, false
	}
	target := limit - (limit*(100-runtimeMemoryLimitPercent))/100
	if target > math.MaxInt64 {
		target = math.MaxInt64
	}
	if target == 0 {
		return 0, false
	}
	return int64(target), true
}

// ApplyContainerMemoryLimit lowers the Go runtime memory limit to 85% of the
// container's readable cgroup memory limit unless GOMEMLIMIT is already set.
// It returns the limit applied and whether one was applied. A missing limit
// leaves the runtime unchanged.
func ApplyContainerMemoryLimit() (int64, bool) {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return 0, false
	}
	_, limit, ok := readContainerMemory()
	if !ok {
		return 0, false
	}
	target, ok := runtimeMemoryLimitTarget(limit)
	if !ok {
		return 0, false
	}
	current := debug.SetMemoryLimit(-1)
	if target >= current {
		return 0, false
	}
	debug.SetMemoryLimit(target)
	return target, true
}
