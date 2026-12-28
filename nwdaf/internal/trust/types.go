// Package trust holds the domain types and the scoring pipeline.
package trust

import (
	"fmt"
	"math"
	"regexp"
	"slices"
)

const (
	// WindowSeconds is the length of a tumbling window, LookBackSeconds how long
	// after its last event a UE keeps being scored, and HistorySeconds how much
	// of a UE's past one score needs. They match uetrust/schema.py.
	WindowSeconds   = 5
	LookBackSeconds = 300
	HistorySeconds  = 360
)

// Events must match EVENTS in uetrust/schema.py.
var Events = []string{
	"REG_REQ", "REG_ACCEPT", "REG_REJECT", "DEREG_REQ",
	"AUTH_INIT", "AUTH_SUCC", "AUTH_FAIL",
	"PDU_EST", "PDU_REL",
	"CM_CONNECTED", "CM_IDLE",
	"HO_INIT", "HO_COMP", "LOC_UPDATE",
}

var (
	// A SUPI, or a SUCI when the AMF never learned the SUPI behind it.
	identity = regexp.MustCompile(`^(imsi-[0-9]{5,15}|suci-[0-9A-Za-z-]{5,300})$`)
	cellID   = regexp.MustCompile(`^[0-9A-Fa-f]{0,9}$`)
)

// Event is one control-plane event of one UE.
type Event struct {
	SUPI   string  `json:"supi" bson:"supi"`
	TS     float64 `json:"ts" bson:"ts"` // Unix seconds
	Event  string  `json:"event" bson:"event"`
	Cell   string  `json:"cell" bson:"cell"`
	Source string  `json:"source" bson:"source"` // synthetic or testbed
}

func (e Event) Validate() error {
	switch {
	case !identity.MatchString(e.SUPI):
		return fmt.Errorf("supi %q is not valid", e.SUPI)
	case !slices.Contains(Events, e.Event):
		return fmt.Errorf("event %q is not known", e.Event)
	case !cellID.MatchString(e.Cell):
		return fmt.Errorf("cell %q is not an NR cell identity", e.Cell)
	case e.Source != "synthetic" && e.Source != "testbed":
		return fmt.Errorf("source must be \"synthetic\" or \"testbed\", not %q", e.Source)
	case math.IsNaN(e.TS) || e.TS < 1 || e.TS > 1e11:
		return fmt.Errorf("ts must be Unix seconds")
	}
	return nil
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
	TS             int64              `json:"ts" bson:"ts"` // end of the window, Unix seconds
	Source         string             `json:"source" bson:"source"`
	Cell           string             `json:"cell" bson:"cell"` // last one seen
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
	Counters       map[string]float64 `json:"counters" bson:"counters"`
	Model          string             `json:"model" bson:"model"`
	TrainedOn      string             `json:"trained_on" bson:"trained_on"`
}
