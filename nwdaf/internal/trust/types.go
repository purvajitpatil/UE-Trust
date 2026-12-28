// Package trust holds the domain types and the scoring pipeline.
package trust

import (
	"errors"
	"fmt"
	"math"
	"regexp"
)

// History is the number of windows the model looks back on.
const History = 30

// Counters must match COUNTERS in uetrust/schema.py.
var Counters = []string{
	"reg_requests", "reg_accepts", "reg_rejects", "auth_requests",
	"auth_sync_failures", "auth_mac_failures", "auth_res_failures",
	"auth_resync_rejects", "auth_rejects", "deregistrations", "implicit_deregs",
	"contexts_opened", "gnb_count", "pdu_requests",
	"ul_bytes", "dl_bytes", "ul_packets", "dl_packets",
}

var known = func() map[string]bool {
	m := map[string]bool{"ts": true}
	for _, c := range Counters {
		m[c] = true
	}
	return m
}()

// A SUPI, or a SUCI when the AMF never learned the SUPI behind it.
var identity = regexp.MustCompile(`^(imsi-[0-9]{5,15}|suci-[0-9A-Za-z-]{5,300})$`)

// Window is one UE's telemetry for one period.
type Window struct {
	SUPI     string             `json:"supi" bson:"supi"`
	TS       int64              `json:"ts" bson:"ts"` // end of the window, Unix seconds
	Source   string             `json:"source" bson:"source"`
	Counters map[string]float64 `json:"counters" bson:"counters"`
}

// ParseWindow reads the flat JSON form the collector sends.
func ParseWindow(raw map[string]any) (Window, error) {
	w := Window{Counters: make(map[string]float64, len(Counters))}
	w.SUPI, _ = raw["supi"].(string)
	if !identity.MatchString(w.SUPI) {
		return w, fmt.Errorf("supi %q is not valid", w.SUPI)
	}
	switch w.Source, _ = raw["source"].(string); w.Source {
	case "synthetic", "testbed":
	default:
		return w, fmt.Errorf("source must be \"synthetic\" or \"testbed\", not %q", w.Source)
	}
	ts, ok := raw["ts"].(float64)
	if !ok || ts < 1 || ts > math.MaxInt32*2 {
		return w, errors.New("ts must be Unix seconds")
	}
	w.TS = int64(ts)
	for name, value := range raw {
		if name == "supi" || name == "source" || name == "ts" {
			continue
		}
		n, ok := value.(float64)
		if !known[name] || !ok || n < 0 {
			return w, fmt.Errorf("%s: unknown counter or not a non-negative number", name)
		}
		w.Counters[name] = n
	}
	for _, name := range Counters {
		if _, ok := w.Counters[name]; !ok {
			return w, fmt.Errorf("%s is missing", name)
		}
	}
	return w, nil
}

// Reason is one SHAP contribution.
type Reason struct {
	Feature      string  `json:"feature" bson:"feature"`
	Text         string  `json:"text" bson:"text"`
	Value        float64 `json:"value" bson:"value"`
	Contribution float64 `json:"contribution" bson:"contribution"`
}

// Assessment is the model's answer for one window.
type Assessment struct {
	SUPI           string             `json:"supi" bson:"supi"`
	TS             int64              `json:"ts" bson:"ts"`
	Source         string             `json:"source" bson:"source"`
	Verdict        string             `json:"verdict" bson:"verdict"`
	Confidence     float64            `json:"confidence" bson:"confidence"`
	Probabilities  map[string]float64 `json:"probabilities" bson:"probabilities"`
	Anomaly        float64            `json:"anomaly" bson:"anomaly"`
	Risk           float64            `json:"risk" bson:"risk"`
	Trust          float64            `json:"trust" bson:"trust"`
	Level          string             `json:"level" bson:"level"`
	Action         string             `json:"action" bson:"action"`
	ExplainedClass string             `json:"explained_class" bson:"explained_class"`
	Reasons        []Reason           `json:"reasons" bson:"reasons"`
	Model          string             `json:"model" bson:"model"`
	TrainedOn      string             `json:"trained_on" bson:"trained_on"`
}
