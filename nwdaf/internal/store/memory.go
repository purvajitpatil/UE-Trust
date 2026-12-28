package store

import (
	"context"
	"sort"
	"sync"

	"github.com/shivsom/ue-trust/nwdaf/internal/trust"
)

// Memory is a Store for tests.
type Memory struct {
	mu      sync.Mutex
	windows map[string][]trust.Window
	history map[string][]trust.Assessment
}

func NewMemory() *Memory {
	return &Memory{windows: map[string][]trust.Window{}, history: map[string][]trust.Assessment{}}
}

func tail[T any](s []T, n int) []T {
	if len(s) > n {
		s = s[len(s)-n:]
	}
	return append([]T{}, s...)
}

func (m *Memory) Ping(context.Context) error { return nil }

func (m *Memory) Recent(_ context.Context, supi string, n int) ([]trust.Window, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return tail(m.windows[supi], n), nil
}

func (m *Memory) History(_ context.Context, supi string, n int) ([]trust.Assessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return tail(m.history[supi], n), nil
}

func (m *Memory) Latest(_ context.Context, supi string) (*trust.Assessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.history[supi]
	if len(h) == 0 {
		return nil, nil
	}
	a := h[len(h)-1]
	return &a, nil
}

func (m *Memory) Fleet(context.Context) ([]trust.Assessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []trust.Assessment{}
	for _, h := range m.history {
		out = append(out, h[len(h)-1])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Trust < out[j].Trust })
	return out, nil
}

func (m *Memory) Save(_ context.Context, w trust.Window, a trust.Assessment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.windows[w.SUPI] = append(m.windows[w.SUPI], w)
	m.history[a.SUPI] = append(m.history[a.SUPI], a)
	return nil
}
