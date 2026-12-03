package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// RateLimitStore allows distributed rate limiting.
type RateLimitStore interface {
	Allow(key string, perMin int) bool
}

type rlWindow struct {
	count   int
	resetAt time.Time
}

// memoryRateLimit is per-process.
type memoryRateLimit struct {
	mu      sync.Mutex
	windows map[string]*rlWindow
}

func newMemoryRateLimit() *memoryRateLimit { return &memoryRateLimit{windows: map[string]*rlWindow{}} }

func (m *memoryRateLimit) Allow(key string, perMin int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	w := m.windows[key]
	if w == nil || now.After(w.resetAt) {
		w = &rlWindow{count: 0, resetAt: now.Add(time.Minute)}
		m.windows[key] = w
	}
	w.count++
	return w.count <= perMin
}

// fileRateLimit shares state via a JSON file (approx distributed; not lock-free atomic).
type fileRateLimit struct {
	mu   sync.Mutex
	dir  string
	file string
}

func newFileRateLimit(dir string) *fileRateLimit {
	_ = os.MkdirAll(dir, 0o755)
	return &fileRateLimit{dir: dir, file: filepath.Join(dir, "rate-limits.json")}
}

func (f *fileRateLimit) Allow(key string, perMin int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	data := map[string]*rlWindow{}
	if b, err := os.ReadFile(f.file); err == nil {
		_ = json.Unmarshal(b, &data)
	}
	w := data[key]
	if w == nil || now.After(w.resetAt) {
		w = &rlWindow{count: 0, resetAt: now.Add(time.Minute)}
		data[key] = w
	}
	w.count++
	if b, err := json.Marshal(data); err == nil {
		_ = os.WriteFile(f.file, b, 0o644)
	}
	return w.count <= perMin
}
