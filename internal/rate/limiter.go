// Package rate provides a simple token-bucket limiter for scope-safe pacing.
package rate

import (
	"sync"
	"time"
)

// Limiter is a process-local token bucket (per engagement host group).
type Limiter struct {
	mu         sync.Mutex
	interval   time.Duration
	last       time.Time
	maxBurst   int
	tokens     float64
	refillRate float64 // tokens per second
}

// New creates a limiter at rps requests/sec with optional burst (default 1).
func New(rps float64, burst int) *Limiter {
	if rps <= 0 {
		rps = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &Limiter{
		interval:   time.Duration(float64(time.Second) / rps),
		maxBurst:   burst,
		tokens:     float64(burst),
		refillRate: rps,
		last:       time.Now(),
	}
}

// Wait blocks until a token is available (context-free; use short waits in loops).
func (l *Limiter) Wait() {
	for {
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.last).Seconds()
		l.last = now
		l.tokens += elapsed * l.refillRate
		if l.tokens > float64(l.maxBurst) {
			l.tokens = float64(l.maxBurst)
		}
		if l.tokens >= 1 {
			l.tokens--
			l.mu.Unlock()
			return
		}
		// need to wait
		need := (1 - l.tokens) / l.refillRate
		l.mu.Unlock()
		if need < 0.01 {
			need = 0.01
		}
		time.Sleep(time.Duration(need * float64(time.Second)))
	}
}

// Try returns true if a token was taken without blocking.
func (l *Limiter) Try() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(l.last).Seconds()
	l.last = now
	l.tokens += elapsed * l.refillRate
	if l.tokens > float64(l.maxBurst) {
		l.tokens = float64(l.maxBurst)
	}
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	return false
}

// Global optional shared limiter (set by CLI from scope max_request_rate).
var global *Limiter
var globalMu sync.Mutex

func SetGlobal(rps float64, burst int) {
	globalMu.Lock()
	defer globalMu.Unlock()
	global = New(rps, burst)
}

func GlobalWait() {
	globalMu.Lock()
	l := global
	globalMu.Unlock()
	if l != nil {
		l.Wait()
	}
}
