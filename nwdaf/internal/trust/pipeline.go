package trust

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"time"
)

// Store keeps events and assessments.
type Store interface {
	SaveEvents(ctx context.Context, events []Event) error
	// Events returns a UE's events with from < ts <= to, oldest first.
	Events(ctx context.Context, supi string, from, to float64) ([]Event, error)
	// LastSeen returns the time of each UE's newest event after `from`.
	LastSeen(ctx context.Context, from float64) (map[string]float64, error)
	// Latest returns the newest assessment of a UE, or nil.
	Latest(ctx context.Context, supi string) (*Assessment, error)
	Save(ctx context.Context, a Assessment) error
	// Fleet returns the newest assessment of every UE.
	Fleet(ctx context.Context) ([]Assessment, error)
	// History returns up to n assessments of a UE, oldest first.
	History(ctx context.Context, supi string, n int) ([]Assessment, error)
	Ping(ctx context.Context) error
}

// Scorer turns a UE's recent events into an assessment of the window ending at `end`.
type Scorer interface {
	Score(ctx context.Context, supi string, end int64, events []Event, prev *float64) (*Assessment, error)
}

// Sink receives a copy of every assessment. It is optional and best effort.
type Sink interface {
	Write(ctx context.Context, a Assessment) error
}

type Observer interface {
	Received(e Event)
	Assessed(a Assessment, previous string)
	SinkFailed(err error)
}

// Pipeline stores events as they arrive and scores every live UE at the end of
// each window.
type Pipeline struct {
	Store    Store
	Scorer   Scorer
	Sink     Sink // may be nil
	Observer Observer
	Now      func() time.Time // the clock, if not the real one

	mu       sync.Mutex
	lastSeen map[string]float64
}

// ErrStale means every event was too old to be scored live.
var ErrStale = errors.New("events are too old, or too far in the future, to be scored live")

// Resume picks up the UEs that were live before a restart.
func (p *Pipeline) Resume(ctx context.Context) error {
	seen, err := p.Store.LastSeen(ctx, p.now()-LookBackSeconds)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastSeen = seen
	return nil
}

func (p *Pipeline) now() float64 {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	return float64(now().UnixNano()) / 1e9
}

// Ingest stores events. Those outside the live period are dropped and counted.
func (p *Pipeline) Ingest(ctx context.Context, events []Event) (accepted, stale int, err error) {
	now := p.now()
	keep := make([]Event, 0, len(events))
	for _, e := range events {
		if e.TS > now-LookBackSeconds && e.TS < now+WindowSeconds {
			keep = append(keep, e)
		}
	}
	stale = len(events) - len(keep)
	if len(keep) == 0 {
		return 0, stale, ErrStale
	}
	if err := p.Store.SaveEvents(ctx, keep); err != nil {
		return 0, stale, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastSeen == nil {
		p.lastSeen = map[string]float64{}
	}
	for _, e := range keep {
		p.lastSeen[e.SUPI] = max(p.lastSeen[e.SUPI], e.TS)
		p.Observer.Received(e)
	}
	return len(keep), stale, nil
}

// Run scores each window shortly after it ends, until ctx is done.
func (p *Pipeline) Run(ctx context.Context) {
	const grace = 1.0 // for events still on their way
	for {
		now := p.now()
		end := (math.Floor((now-grace)/WindowSeconds) + 1) * WindowSeconds
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration((end + grace - now) * 1e9)):
		}
		if err := p.Tick(ctx, int64(end)); err != nil && ctx.Err() == nil {
			slog.Error("window not fully scored", "end", int64(end), "error", err)
		}
	}
}

// Tick scores the window ending at `end` for every live UE.
func (p *Pipeline) Tick(ctx context.Context, end int64) error {
	p.mu.Lock()
	live := make([]string, 0, len(p.lastSeen))
	for supi, ts := range p.lastSeen {
		if ts > float64(end-LookBackSeconds) {
			live = append(live, supi)
		} else {
			delete(p.lastSeen, supi)
		}
	}
	p.mu.Unlock()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs error
		slot = make(chan struct{}, 8)
	)
	for _, supi := range live {
		wg.Add(1)
		slot <- struct{}{}
		go func() {
			defer func() { <-slot; wg.Done() }()
			if err := p.score(ctx, supi, end); err != nil {
				mu.Lock()
				defer mu.Unlock()
				if errs == nil {
					errs = err // one is enough to log
				}
			}
		}()
	}
	wg.Wait()
	return errs
}

func (p *Pipeline) score(ctx context.Context, supi string, end int64) error {
	last, err := p.Store.Latest(ctx, supi)
	if err != nil {
		return err
	}
	if last != nil && last.TS >= end {
		return nil
	}
	events, err := p.Store.Events(ctx, supi, float64(end-HistorySeconds), float64(end))
	if err != nil || len(events) == 0 {
		return err
	}
	var prev *float64
	level := ""
	if last != nil {
		prev, level = &last.Trust, last.Level
	}
	a, err := p.Scorer.Score(ctx, supi, end, events, prev)
	if err != nil {
		return err
	}
	a.SUPI, a.TS, a.Source = supi, end, events[len(events)-1].Source
	for _, e := range events {
		if e.Cell != "" {
			a.Cell = e.Cell
		}
	}
	if err := p.Store.Save(ctx, *a); err != nil {
		return err
	}
	p.Observer.Assessed(*a, level)
	if p.Sink != nil {
		if err := p.Sink.Write(ctx, *a); err != nil {
			p.Observer.SinkFailed(err)
		}
	}
	return nil
}
