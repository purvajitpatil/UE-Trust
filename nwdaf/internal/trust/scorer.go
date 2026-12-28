package trust

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxEvents is the most the scoring service accepts for one UE.
const maxEvents = 20000

// HTTPScorer calls the Python scoring service.
type HTTPScorer struct {
	URL    string
	Client *http.Client
}

func NewHTTPScorer(url string) *HTTPScorer {
	return &HTTPScorer{URL: strings.TrimRight(url, "/"), Client: &http.Client{Timeout: 15 * time.Second}}
}

func (s *HTTPScorer) Score(ctx context.Context, supi string, end int64, events []Event, prev *float64) (*Assessment, error) {
	if len(events) > maxEvents {
		events = events[len(events)-maxEvents:]
	}
	type event struct {
		TS    float64 `json:"ts"`
		Event string  `json:"event"`
		Cell  string  `json:"cell"`
	}
	rows := make([]event, len(events))
	for i, e := range events {
		rows[i] = event{e.TS, e.Event, e.Cell}
	}
	body, err := json.Marshal(map[string]any{"supi": supi, "end": end, "events": rows, "prev_trust": prev})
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
