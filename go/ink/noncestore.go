package ink

import (
	"errors"
	"sync"
	"time"
)

// ErrNonceStoreFull is returned by MemoryNonceStore when every slot holds a
// nonce whose acceptance window is still open. VerifyInkAuth maps it to
// nonce_store_error, so the request fails closed instead of the store
// forgetting a live nonce.
var ErrNonceStoreFull = errors.New("ink: nonce store full of unexpired entries")

// nonceRetention is how long a recorded nonce must stay: a message stamped at
// the edge of the allowed future skew is still accepted until the replay
// window has run out from its timestamp.
const nonceRetention = maxTimestampAge + maxFutureTimestamp

// MemoryNonceStore is an in-process AtomicNonceStore for a single-process
// receiver, the same bounded store the reference receiver example keeps per
// worker isolate. It is global to the process, which is the stronger of the
// two §3.5 scopes: single use holds across senders with no per-sender key.
//
// A nonce stays until its acceptance interval has passed and only expired
// entries are evicted. When every slot is live the store refuses new nonces
// with ErrNonceStoreFull, so size capacity above the peak accepted in that
// interval. A receiver running more than one process needs a shared store.
type MemoryNonceStore struct {
	mu       sync.Mutex
	capacity int
	now      func() time.Time
	expiry   map[string]time.Time
	queue    []string
}

// NewMemoryNonceStore returns a store holding at most capacity nonces, with a
// floor of 64.
func NewMemoryNonceStore(capacity int) *MemoryNonceStore {
	if capacity < 64 {
		capacity = 64
	}
	return &MemoryNonceStore{capacity: capacity, now: time.Now, expiry: make(map[string]time.Time)}
}

// Has reports whether nonce is recorded and its window is still open.
func (s *MemoryNonceStore) Has(nonce string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpired(s.now())
	_, ok := s.expiry[nonce]
	return ok, nil
}

// Add records nonce. Recording a nonce already present is a no-op. It
// returns ErrNonceStoreFull when no slot has expired.
func (s *MemoryNonceStore) Add(nonce string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.add(nonce)
}

// AddIfAbsent records nonce under one lock and reports whether it was new. A
// nonce already present returns false with no error, even when the store is
// full, so a replay is still reported as a replay.
func (s *MemoryNonceStore) AddIfAbsent(nonce string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpired(s.now())
	if _, ok := s.expiry[nonce]; ok {
		return false, nil
	}
	if err := s.add(nonce); err != nil {
		return false, err
	}
	return true, nil
}

// Len is the number of nonces currently recorded.
func (s *MemoryNonceStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpired(s.now())
	return len(s.expiry)
}

func (s *MemoryNonceStore) add(nonce string) error {
	now := s.now()
	s.evictExpired(now)
	if _, ok := s.expiry[nonce]; ok {
		return nil
	}
	if len(s.expiry) >= s.capacity {
		return ErrNonceStoreFull
	}
	s.expiry[nonce] = now.Add(nonceRetention)
	s.queue = append(s.queue, nonce)
	return nil
}

// evictExpired drops entries from the front of the insertion queue while they
// have expired. It stops at the first live entry, so a clock that steps
// backwards can delay eviction but never drops a nonce early.
func (s *MemoryNonceStore) evictExpired(now time.Time) {
	i := 0
	for i < len(s.queue) {
		exp, ok := s.expiry[s.queue[i]]
		if ok && now.Before(exp) {
			break
		}
		delete(s.expiry, s.queue[i])
		i++
	}
	if i > 0 {
		s.queue = append(s.queue[:0:0], s.queue[i:]...)
	}
}
