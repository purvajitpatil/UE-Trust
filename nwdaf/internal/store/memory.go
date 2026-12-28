package store

import (
	"context"
	"sort"
	"sync"

	"github.com/purvajitpatil/ue-trust/nwdaf/internal/trust"
)

// Memory is a Store for tests.
type Memory struct {
	mu      sync.Mutex
	events  map[string][]trust.Event
	history map[string][]trust.Assessment
}

func NewMemory() *Memory {
	return &Memory{events: map[string][]trust.Event{}, history: map[string][]trust.Assessment{}}
}

func tail[T any](s []T, n int) []T {
	if len(s) > n {
		s = s[len(s)-n:]
	}
	return append([]T{}, s...)
}

func (m *Memory) Ping(context.Context) error { return nil }

func (m *Memory) SaveEvents(_ context.Context, events []trust.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range events {
		l := append(m.events[e.SUPI], e)
		sort.SliceStable(l, func(i, j int) bool { return l[i].TS < l[j].TS })
		m.events[e.SUPI] = l
	}
	return nil
}

func (m *Memory) Events(_ context.Context, supi string, from, to float64) ([]trust.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []trust.Event{}
	for _, e := range m.events[supi] {
		if e.TS > from && e.TS <= to {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *Memory) LastSeen(_ context.Context, from float64) (map[string]float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]float64{}
	for supi, l := range m.events {
		if ts := l[len(l)-1].TS; ts > from {
			out[supi] = ts
		}
	}
	return out, nil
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

func (m *Memory) Save(_ context.Context, a trust.Assessment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history[a.SUPI] = append(m.history[a.SUPI], a)
	return nil
}
