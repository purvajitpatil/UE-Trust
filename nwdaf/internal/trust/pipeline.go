package trust

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Store keeps telemetry and assessments.
type Store interface {
	// Recent returns up to n windows of a UE, oldest first.
	Recent(ctx context.Context, supi string, n int) ([]Window, error)
	// Latest returns the newest assessment of a UE, or nil.
	Latest(ctx context.Context, supi string) (*Assessment, error)
	Save(ctx context.Context, w Window, a Assessment) error
	// Fleet returns the newest assessment of every UE.
	Fleet(ctx context.Context) ([]Assessment, error)
	// History returns up to n assessments of a UE, oldest first.
	History(ctx context.Context, supi string, n int) ([]Assessment, error)
	Ping(ctx context.Context) error
}

// Scorer turns recent windows into an assessment.
type Scorer interface {
	Score(ctx context.Context, supi string, windows []Window, prev *float64) (*Assessment, error)
}

// Sink receives a copy of every assessment. It is optional and best effort.
type Sink interface {
	Write(ctx context.Context, w Window, a Assessment) error
}

type Observer interface {
	Assessed(a Assessment, previous string)
	SinkFailed(err error)
}

type Pipeline struct {
	Store    Store
	Scorer   Scorer
	Sink     Sink // may be nil
	Observer Observer

	// One UE's windows depend on each other, so they are handled in turn.
	locks [256]sync.Mutex
}

func (p *Pipeline) lock(supi string) *sync.Mutex {
	h := uint32(2166136261)
	for i := 0; i < len(supi); i++ {
		h = (h ^ uint32(supi[i])) * 16777619
	}
	return &p.locks[h%uint32(len(p.locks))]
}

// Ingest scores windows, UEs in parallel and each UE's windows in time order.
// Windows that are not newer than the last one stored are skipped, so sending
// a batch twice is harmless.
func (p *Pipeline) Ingest(ctx context.Context, windows []Window) (scored, skipped int, err error) {
	byUE := map[string][]Window{}
	for _, w := range windows {
		byUE[w.SUPI] = append(byUE[w.SUPI], w)
	}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		slot = make(chan struct{}, 8)
	)
	for supi, ws := range byUE {
		wg.Add(1)
		slot <- struct{}{}
		go func() {
			defer func() { <-slot; wg.Done() }()
			s, k, e := p.ingestUE(ctx, supi, ws)
			mu.Lock()
			defer mu.Unlock()
			scored, skipped = scored+s, skipped+k
			if e != nil && err == nil {
				err = e
			}
		}()
	}
	wg.Wait()
	return scored, skipped, err
}

func (p *Pipeline) ingestUE(ctx context.Context, supi string, ws []Window) (scored, skipped int, err error) {
	l := p.lock(supi)
	l.Lock()
	defer l.Unlock()

	sort.SliceStable(ws, func(i, j int) bool { return ws[i].TS < ws[j].TS })
	last, err := p.Store.Latest(ctx, supi)
	if err != nil {
		return 0, 0, err
	}
	recent, err := p.Store.Recent(ctx, supi, History-1)
	if err != nil {
		return 0, 0, err
	}
	for _, w := range ws {
		if last != nil && w.TS <= last.TS {
			skipped++
			continue
		}
		recent = append(recent, w)
		if len(recent) > History {
			recent = recent[len(recent)-History:]
		}
		var prev *float64
		level := ""
		if last != nil {
			prev, level = &last.Trust, last.Level
		}
		a, err := p.Scorer.Score(ctx, supi, recent, prev)
		if err != nil {
			return scored, skipped, err
		}
		a.SUPI, a.TS, a.Source = supi, w.TS, w.Source
		if err := p.Store.Save(ctx, w, *a); err != nil {
			return scored, skipped, err
		}
		p.Observer.Assessed(*a, level)
		if p.Sink != nil {
			if err := p.Sink.Write(ctx, w, *a); err != nil {
				p.Observer.SinkFailed(err)
			}
		}
		last = a
		scored++
	}
	return scored, skipped, nil
}

// HTTPScorer calls the Python scoring service.
type HTTPScorer struct {
	URL    string
	Client *http.Client
}

func NewHTTPScorer(url string) *HTTPScorer {
	return &HTTPScorer{URL: strings.TrimRight(url, "/"), Client: &http.Client{Timeout: 15 * time.Second}}
}

func (s *HTTPScorer) Score(ctx context.Context, supi string, windows []Window, prev *float64) (*Assessment, error) {
	rows := make([]map[string]float64, len(windows))
	for i, w := range windows {
		row := make(map[string]float64, len(w.Counters)+1)
		for k, v := range w.Counters {
			row[k] = v
		}
		row["ts"] = float64(w.TS)
		rows[i] = row
	}
	body, err := json.Marshal(map[string]any{"supi": supi, "windows": rows, "prev_trust": prev})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+"/score", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("scoring service: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 500))
		return nil, fmt.Errorf("scoring service: %s: %s", res.Status, msg)
	}
	var a Assessment
	if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
		return nil, fmt.Errorf("scoring service: %w", err)
	}
	return &a, nil
}
