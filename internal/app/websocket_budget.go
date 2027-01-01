package app

import (
	"net/netip"
	"runtime"
	"sync"
	"time"
)

// Full-check work budgets (issue #1216). A full WebSocket message check costs
// processing time that grows with the message's bytes and values, so a fixed
// count of checks per second both closed busy ordinary connections and let a
// hostile connection spend seconds of CPU. The budget is instead an allowance
// of processing time per one-second window, shared at three levels: one
// socket, one client's open sockets, and the whole replica. A check reserves
// an estimate from the message's size before it runs and settles the measured
// time afterwards; a message that does not fit is counted unchecked and its
// close reason and signal name the level that refused it.
const (
	websocketSocketCheckWork   = 2 * time.Second
	websocketClientCheckWork   = 4 * time.Second
	websocketReplicaCheckShare = 250 * time.Millisecond
	websocketReplicaCheckFloor = time.Second
	websocketEstimateBase      = 2 * time.Millisecond
	websocketEstimatePerByte   = 20 * time.Microsecond
	websocketEstimatePerValue  = 300 * time.Microsecond
	websocketEstimateCeiling   = 1500 * time.Millisecond
)

// websocketBudgetSocket, websocketBudgetClient and websocketBudgetReplica
// name the level that refused a check, so the access row records which limit
// was reached.
const (
	websocketBudgetSocket  = "socket"
	websocketBudgetClient  = "client"
	websocketBudgetReplica = "replica"
)

func websocketBudgetSignal(level string) string {
	switch level {
	case websocketBudgetClient:
		return "websocket_inspection_client_budget_exceeded"
	case websocketBudgetReplica:
		return "websocket_inspection_replica_budget_exceeded"
	default:
		return "websocket_inspection_budget_exceeded"
	}
}

func websocketBudgetReason(level string) string {
	switch level {
	case websocketBudgetClient:
		return "inspection client budget exceeded"
	case websocketBudgetReplica:
		return "inspection replica budget exceeded"
	default:
		return "inspection budget exceeded"
	}
}

// websocketWorkWindow is the work one one-second window has committed. It
// stores the second it belongs to so a new second resets it.
type websocketWorkWindow struct {
	second int64
	used   time.Duration
}

func (w *websocketWorkWindow) advance(second int64) {
	if w.second != second {
		w.second, w.used = second, 0
	}
}

// reserve commits estimate when it fits under limit in the window for second.
func (w *websocketWorkWindow) reserve(second int64, estimate, limit time.Duration) bool {
	w.advance(second)
	if w.used+estimate > limit {
		return false
	}
	w.used += estimate
	return true
}

// refund returns a reservation that was not used because another level
// refused it.
func (w *websocketWorkWindow) refund(second int64, estimate time.Duration) {
	if w.second != second {
		return
	}
	w.used -= estimate
	if w.used < 0 {
		w.used = 0
	}
}

// settle replaces a reservation's estimate with the measured elapsed work. A
// check that straddles a window boundary charges its measured work to the
// newer window that is current.
func (w *websocketWorkWindow) settle(second int64, estimate, elapsed time.Duration) {
	if w.second == second {
		w.used += elapsed - estimate
		if w.used < 0 {
			w.used = 0
		}
		return
	}
	if w.second < second {
		w.second, w.used = second, 0
	}
	w.used += elapsed
}

// websocketEstimateWork returns the admission estimate for a full check of
// one message: p bytes of payload and values inspected. The constants are
// measured full-check costs (a base cost per transaction, a per-byte scan
// cost and a per-value cost), rounded up for stricter policies; the ceiling
// keeps one oversized message from consuming a whole window before the
// inspection-bound outcome is reported.
func websocketEstimateWork(payloadBytes, values int) time.Duration {
	estimate := websocketEstimateBase + time.Duration(payloadBytes)*websocketEstimatePerByte + time.Duration(values)*websocketEstimatePerValue
	if estimate > websocketEstimateCeiling {
		return websocketEstimateCeiling
	}
	return estimate
}

// websocketReplicaCheckWork returns the replica-wide allowance per second: a
// quarter of the replica's CPU cores in CPU-seconds, at least one second.
func websocketReplicaCheckWork(cores int) time.Duration {
	if cores < 1 {
		cores = 1
	}
	limit := time.Duration(cores) * websocketReplicaCheckShare
	if limit < websocketReplicaCheckFloor {
		return websocketReplicaCheckFloor
	}
	return limit
}

type websocketClientKey struct {
	bucket connectionBucketKey
	client netip.Addr
}

// websocketClientWork is one client's shared allowance and the number of open
// sockets holding it.
type websocketClientWork struct {
	key    websocketClientKey
	refs   int
	window websocketWorkWindow
}

// websocketCheckBudgets holds the replica-wide allowance and the per-client
// allowances shared by the sockets of one replica. Its zero value uses the
// documented defaults; the limit fields exist so tests can choose small
// values.
type websocketCheckBudgets struct {
	mu           sync.Mutex
	replica      websocketWorkWindow
	clients      map[websocketClientKey]*websocketClientWork
	socketLimit  time.Duration
	clientLimit  time.Duration
	replicaLimit time.Duration
}

func (b *websocketCheckBudgets) socketAllowance() time.Duration {
	if b.socketLimit > 0 {
		return b.socketLimit
	}
	return websocketSocketCheckWork
}

func (b *websocketCheckBudgets) clientAllowance() time.Duration {
	if b.clientLimit > 0 {
		return b.clientLimit
	}
	return websocketClientCheckWork
}

func (b *websocketCheckBudgets) replicaAllowance() time.Duration {
	if b.replicaLimit > 0 {
		return b.replicaLimit
	}
	return websocketReplicaCheckWork(runtime.GOMAXPROCS(0))
}

// open returns the client work entry for one open socket, creating it on the
// first socket of that client. close releases the same entry.
func (b *websocketCheckBudgets) open(bucket connectionBucketKey, client netip.Addr) *websocketClientWork {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.clients == nil {
		b.clients = map[websocketClientKey]*websocketClientWork{}
	}
	key := websocketClientKey{bucket: bucket, client: clientLimitAddr(client)}
	work := b.clients[key]
	if work == nil {
		work = &websocketClientWork{key: key}
		b.clients[key] = work
	}
	work.refs++
	return work
}

func (b *websocketCheckBudgets) close(work *websocketClientWork) {
	if work == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if work.refs > 0 {
		work.refs--
	}
	if work.refs == 0 && b.clients[work.key] == work {
		delete(b.clients, work.key)
	}
}

// reserveCheckWork commits estimate against the client and replica windows.
// It reports the level that refused the check, or an empty string when both
// accepted it.
func (b *websocketCheckBudgets) reserveCheckWork(work *websocketClientWork, second int64, estimate time.Duration) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !work.window.reserve(second, estimate, b.clientAllowance()) {
		return websocketBudgetClient
	}
	if !b.replica.reserve(second, estimate, b.replicaAllowance()) {
		work.window.refund(second, estimate)
		return websocketBudgetReplica
	}
	return ""
}

func (b *websocketCheckBudgets) settleCheckWork(work *websocketClientWork, second int64, estimate, elapsed time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	work.window.settle(second, estimate, elapsed)
	b.replica.settle(second, estimate, elapsed)
}

// websocketCheckReservation holds one admitted check's committed estimate
// until its measured elapsed work can settle the same windows.
type websocketCheckReservation struct {
	session  *websocketSession
	client   *websocketClientWork
	second   int64
	estimate time.Duration
}

// reserveFullCheck admits one full check in the window of now, committing the
// estimate at every level. It returns the reservation, or the level that
// refused the check.
func (s *websocketSession) reserveFullCheck(now time.Time, estimate time.Duration) (*websocketCheckReservation, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	second := now.Unix()
	if !s.checkWindow.reserve(second, estimate, s.socketAllowance()) {
		return nil, websocketBudgetSocket
	}
	reservation := &websocketCheckReservation{session: s, client: s.clientWork, second: second, estimate: estimate}
	if s.budgets != nil && s.clientWork != nil {
		if level := s.budgets.reserveCheckWork(s.clientWork, second, estimate); level != "" {
			s.checkWindow.refund(second, estimate)
			return nil, level
		}
	}
	s.fullChecks++
	return reservation, ""
}

func (s *websocketSession) socketAllowance() time.Duration {
	if s.budgets != nil {
		return s.budgets.socketAllowance()
	}
	return websocketSocketCheckWork
}

// settle replaces the reservation's estimate with the measured elapsed work
// at every level that committed it.
func (r *websocketCheckReservation) settle(elapsed time.Duration) {
	if r == nil {
		return
	}
	if elapsed < 0 {
		elapsed = 0
	}
	s := r.session
	s.mu.Lock()
	s.checkWindow.settle(r.second, r.estimate, elapsed)
	s.mu.Unlock()
	if s.budgets == nil || r.client == nil {
		return
	}
	s.budgets.settleCheckWork(r.client, r.second, r.estimate, elapsed)
}
