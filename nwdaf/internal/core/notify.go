// Package core talks to the 5G core: it subscribes to AMF and SMF events and
// turns their notifications into telemetry.
//
// Stock free5GC accepts these subscriptions but never sends a notification
// (AMF) or refuses them (SMF). They work on the testbed because its AMF and SMF
// carry the changes from github.com/HenokDanielbfg/5g-testbed-conference.
package core

import (
	"strings"
	"time"

	"github.com/purvajitpatil/ue-trust/nwdaf/internal/trust"
)

// AMFNotification holds the parts of Namf_EventExposure's AmfEventNotification
// that are used here.
type AMFNotification struct {
	NotifyCorrelationID string `json:"notifyCorrelationId"`
	ReportList          []struct {
		Type  string `json:"type"`
		SUPI  string `json:"supi"`
		State *struct {
			Active bool `json:"active"`
		} `json:"state"` // is null for most event types
		TimeStamp  string `json:"timeStamp"`
		RmInfoList []struct {
			RmState    string `json:"rmState"`
			AccessType string `json:"accessType"`
		} `json:"rmInfoList"`
		CmInfoList []struct {
			CmState    string `json:"cmState"`
			AccessType string `json:"accessType"`
		} `json:"cmInfoList"`
		Location *struct {
			NrLocation *struct {
				Ncgi *struct {
					NrCellID string `json:"nrCellId"`
				} `json:"ncgi"`
			} `json:"nrLocation"`
		} `json:"location"`
	} `json:"reportList"`
}

// SMFNotification is the same for NsmfEventExposureNotification.
type SMFNotification struct {
	NotifID     string `json:"notifId"`
	EventNotifs []struct {
		Event     string `json:"event"`
		SUPI      string `json:"supi"`
		TimeStamp string `json:"timeStamp"`
	} `json:"eventNotifs"`
}

const threeGPP = "3GPP_ACCESS"

// when prefers the core's own timestamp, but the testbed's AMF and SMF always
// send 0001-01-01, so the time of arrival is the usual answer.
func when(stamp string, received time.Time) float64 {
	if t, err := time.Parse(time.RFC3339, stamp); err == nil && received.Sub(t).Abs() < time.Minute {
		received = t
	}
	return float64(received.UnixNano()) / 1e9
}

func withPrefix(supi string) string {
	if supi != "" && !strings.Contains(supi, "-") {
		return "imsi-" + supi
	}
	return supi
}

// Events converts a notification. Report types without a use are ignored.
func (n AMFNotification) Events(received time.Time) []trust.Event {
	var out []trust.Event
	for _, r := range n.ReportList {
		e := trust.Event{SUPI: withPrefix(r.SUPI), TS: when(r.TimeStamp, received), Source: "testbed"}
		if l := r.Location; l != nil && l.NrLocation != nil && l.NrLocation.Ncgi != nil {
			e.Cell = l.NrLocation.Ncgi.NrCellID
		}
		switch r.Type {
		case "REGISTRATION_STATE_REPORT":
			if r.State != nil {
				e.Event = map[bool]string{true: "REG_ACCEPT", false: "DEREG_REQ"}[r.State.Active]
			}
			for _, rm := range r.RmInfoList {
				if rm.AccessType == threeGPP {
					e.Event = map[string]string{"REGISTERED": "REG_ACCEPT", "DEREGISTERED": "DEREG_REQ"}[rm.RmState]
				}
			}
		case "CONNECTIVITY_STATE_REPORT":
			for _, cm := range r.CmInfoList {
				if cm.AccessType == threeGPP {
					e.Event = map[string]string{"CONNECTED": "CM_CONNECTED", "IDLE": "CM_IDLE"}[cm.CmState]
				}
			}
		case "LOCATION_REPORT":
			if e.Cell != "" {
				e.Event = "LOC_UPDATE"
			}
		}
		if e.Event != "" {
			out = append(out, e)
		}
	}
	return out
}

func (n SMFNotification) Events(received time.Time) []trust.Event {
	var out []trust.Event
	for _, r := range n.EventNotifs {
		name := map[string]string{"PDU_SES_EST": "PDU_EST", "PDU_SES_REL": "PDU_REL"}[r.Event]
		if name != "" {
			out = append(out, trust.Event{SUPI: withPrefix(r.SUPI), TS: when(r.TimeStamp, received),
				Event: name, Source: "testbed"})
		}
	}
	return out
}
