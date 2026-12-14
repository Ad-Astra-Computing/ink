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

// ErrNonceStoreClockBehind is returned by MemoryNonceStore when the wall
// clock reads earlier than the latest time the store has seen. A nonce it
// already evicted could look fresh again, so it admits nothing new until the
// clock catches up. VerifyInkAuth maps it to nonce_store_error.
var ErrNonceStoreClockBehind = errors.New("ink: nonce store clock is behind its high-water mark")

// nonceRetentionMs is how long a recorded nonce must stay, in wall-clock
// milliseconds: a message stamped at the edge of the allowed future skew is
// still accepted until the replay window has run out from its timestamp.
var nonceRetentionMs = (maxTimestampAge + maxFutureTimestamp).Milliseconds()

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
	now      func() int64
	high     int64
	expiry   map[string]int64
	queue    []string
}

func wallClockMs() int64 { return time.Now().UnixMilli() }

// NewMemoryNonceStore returns a store holding at most capacity nonces, with a
// floor of 64.
func NewMemoryNonceStore(capacity int) *MemoryNonceStore {
	if capacity < 64 {
		capacity = 64
	}
	return &MemoryNonceStore{capacity: capacity, now: wallClockMs, expiry: make(map[string]int64)}
}

// Has reports whether nonce is recorded and its window is still open.
func (s *MemoryNonceStore) Has(nonce string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()
	_, ok := s.expiry[nonce]
	return ok, nil
}

// Add records nonce. Recording a nonce already present is a no-op. It
// returns ErrNonceStoreFull when no slot has expired and
// ErrNonceStoreClockBehind after the wall clock steps back.
func (s *MemoryNonceStore) Add(nonce string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.add(nonce, s.tick())
}

// AddIfAbsent records nonce under one lock and reports whether it was new. A
// nonce already present returns false with no error, even when the store is
// full or the clock is behind, so a replay is still reported as a replay.
func (s *MemoryNonceStore) AddIfAbsent(nonce string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.tick()
	if _, ok := s.expiry[nonce]; ok {
		return false, nil
	}
	if err := s.add(nonce, now); err != nil {
		return false, err
	}
	return true, nil
}

// Len is the number of nonces currently recorded.
func (s *MemoryNonceStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()
	return len(s.expiry)
}

// tick reads the wall clock, raises the high-water mark and evicts against
// the mark, never against a later time. It returns the clock reading.
func (s *MemoryNonceStore) tick() int64 {
	now := s.now()
	if now > s.high {
		s.high = now
	}
	s.evictExpired()
	return now
}

func (s *MemoryNonceStore) add(nonce string, now int64) error {
	if _, ok := s.expiry[nonce]; ok {
		return nil
	}
	if now < s.high {
		return ErrNonceStoreClockBehind
	}
	if len(s.expiry) >= s.capacity {
		return ErrNonceStoreFull
	}
	s.expiry[nonce] = now + nonceRetentionMs
	s.queue = append(s.queue, nonce)
	return nil
}

// evictExpired drops entries whose window closed before the high-water mark.
// Admission only happens at the mark, so the queue is in expiry order and the
// walk stops at the first live entry.
func (s *MemoryNonceStore) evictExpired() {
	i := 0
	for i < len(s.queue) {
		if exp, ok := s.expiry[s.queue[i]]; ok && s.high <= exp {
			break
		}
		delete(s.expiry, s.queue[i])
		i++
	}
	if i > 0 {
		s.queue = append(s.queue[:0:0], s.queue[i:]...)
	}
}
