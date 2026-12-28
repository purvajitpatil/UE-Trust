// Package api serves the NWDAF's HTTP interfaces.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/purvajitpatil/UE-Trust/nwdaf/internal/core"
	"github.com/purvajitpatil/UE-Trust/nwdaf/internal/trust"
)

const (
	maxBody   = 4 << 20
	maxEvents = 5000
	// freshness is how long an assessment stands for a UE's current behaviour.
	freshness = 5 * time.Minute
)

type Server struct {
	Pipeline *trust.Pipeline
	Core     *core.Core // nil when not connected to a 5G core
	Token    string
	Now      func() time.Time
}

// Register adds the routes to a router. An existing Gin-based NWDAF can call it
// on its own engine.
func (s *Server) Register(r gin.IRouter, reg prometheus.Gatherer) {
	if s.Now == nil {
		s.Now = time.Now
	}
	r.GET("/healthz", s.health)
	r.GET("/metrics", gin.WrapH(promhttp.HandlerFor(reg, promhttp.HandlerOpts{})))
	// Called by the core, which cannot send our token. Each notification must
	// carry the correlation id of a live subscription instead.
	r.POST("/nnwdaf-amfEvents", s.amfEvents)
	r.POST("/nnwdaf-smfEvents", s.smfEvents)
	g := r.Group("", s.auth)
	g.POST("/telemetry/v1/events", s.ingest)
	g.POST("/nwdaf/command", s.command)
	g.GET("/status", s.status)
	g.GET("/trust/v1/ues", s.fleet)
	g.GET("/trust/v1/ues/:supi", s.ue)
	g.GET("/nnwdaf-analyticsinfo/v1/analytics", s.analytics)
}

func problem(c *gin.Context, status int, detail string) {
	c.Header("Content-Type", "application/problem+json")
	c.AbortWithStatusJSON(status, gin.H{"status": status, "title": http.StatusText(status), "detail": detail})
}

func internal(c *gin.Context, status int, err error) {
	slog.Error("request failed", "path", c.FullPath(), "error", err)
	problem(c, status, "see the NWDAF log")
}

func (s *Server) auth(c *gin.Context) {
	want := "Bearer " + s.Token
	if s.Token != "" && subtle.ConstantTimeCompare([]byte(c.GetHeader("Authorization")), []byte(want)) != 1 {
		problem(c, http.StatusUnauthorized, "missing or wrong token")
	}
}

func (s *Server) health(c *gin.Context) {
	if err := s.Pipeline.Store.Ping(c); err != nil {
		internal(c, http.StatusServiceUnavailable, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// decode reads a bounded JSON body, or answers with the problem.
func decode(c *gin.Context, into any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	err := json.NewDecoder(c.Request.Body).Decode(into)
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		problem(c, http.StatusRequestEntityTooLarge, "send less at once")
	case err != nil:
		problem(c, http.StatusBadRequest, err.Error())
	}
	return err == nil
}

func (s *Server) ingest(c *gin.Context) {
	var body struct {
		Events []trust.Event `json:"events"`
	}
	if !decode(c, &body) {
		return
	}
	if n := len(body.Events); n == 0 || n > maxEvents {
		problem(c, http.StatusBadRequest, "send between 1 and "+strconv.Itoa(maxEvents)+" events")
		return
	}
	for i, e := range body.Events {
		if err := e.Validate(); err != nil {
			problem(c, http.StatusBadRequest, "event "+strconv.Itoa(i)+": "+err.Error())
			return
		}
	}
	accepted, stale, err := s.Pipeline.Ingest(c, body.Events)
	switch {
	case errors.Is(err, trust.ErrStale):
		problem(c, http.StatusUnprocessableEntity, err.Error())
	case err != nil:
		internal(c, http.StatusInternalServerError, err)
	default:
		c.JSON(http.StatusOK, gin.H{"accepted": accepted, "stale": stale})
	}
}

func (s *Server) amfEvents(c *gin.Context) {
	var n core.AMFNotification
	if decode(c, &n) {
		s.notified(c, "amf", n.NotifyCorrelationID, n.Events(s.Now()))
	}
}

func (s *Server) smfEvents(c *gin.Context) {
	var n core.SMFNotification
	if decode(c, &n) {
		s.notified(c, "smf", n.NotifID, n.Events(s.Now()))
	}
}

func (s *Server) notified(c *gin.Context, target, correlation string, events []trust.Event) {
	if s.Core == nil || !s.Core.Known(target, correlation) {
		problem(c, http.StatusNotFound, "no such subscription")
		return
	}
	valid := events[:0]
	for _, e := range events {
		if err := e.Validate(); err != nil {
			slog.Warn("unusable notification", "from", target, "error", err)
			continue
		}
		valid = append(valid, e)
	}
	if len(valid) > 0 {
		if _, _, err := s.Pipeline.Ingest(c, valid); err != nil {
			internal(c, http.StatusInternalServerError, err)
			return
		}
	}
	c.Status(http.StatusNoContent)
}

// command subscribes or unsubscribes on request, like the testbed's own NWDAF.
func (s *Server) command(c *gin.Context) {
	var body struct {
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if !decode(c, &body) {
		return
	}
	if s.Core == nil || !slices.Contains(s.Core.Targets(), body.Target) {
		problem(c, http.StatusBadRequest, "target must be amf or smf, and set in nwdafcfg.yaml")
		return
	}
	var err error
	switch body.Action {
	case "subscribe":
		err = s.Core.Subscribe(c, body.Target)
	case "unsubscribe":
		err = s.Core.Unsubscribe(c, body.Target)
	default:
		problem(c, http.StatusBadRequest, "action must be subscribe or unsubscribe")
		return
	}
	if err != nil {
		internal(c, http.StatusBadGateway, err)
		return
	}
	c.JSON(http.StatusOK, s.Core.Status())
}

func (s *Server) status(c *gin.Context) {
	out := gin.H{"nwdaf": true, "core": nil}
	if s.Core != nil {
		out["core"] = s.Core.Status()
	}
	c.JSON(http.StatusOK, out)
}

func (s *Server) fleet(c *gin.Context) {
	list, err := s.Pipeline.Store.Fleet(c)
	if err != nil {
		internal(c, http.StatusInternalServerError, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ues": list})
}

func (s *Server) ue(c *gin.Context) {
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "180"))
	if err != nil || limit < 1 || limit > 5000 {
		problem(c, http.StatusBadRequest, "limit must be between 1 and 5000")
		return
	}
	supi := c.Param("supi")
	history, err := s.Pipeline.Store.History(c, supi, limit)
	if err != nil {
		internal(c, http.StatusInternalServerError, err)
		return
	}
	if len(history) == 0 {
		problem(c, http.StatusNotFound, "no telemetry for this UE")
		return
	}
	now := float64(s.Now().UnixNano()) / 1e9
	events, err := s.Pipeline.Store.Events(c, supi, now-trust.LookBackSeconds, now)
	if err != nil {
		internal(c, http.StatusInternalServerError, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"supi": supi, "history": history, "events": events})
}

// The nearest TS 29.520 ExceptionId for each verdict. The enumeration has no
// value for identity theft or failed authentication; it is extensible, so an
// unclassified anomaly gets a value of our own.
var exceptionID = map[string]string{
	"reg_flood":         "TOO_FREQUENT_SERVICE_ACCESS",
	"brute_force":       "TOO_FREQUENT_SERVICE_ACCESS",
	"impossible_travel": "UNEXPECTED_UE_LOCATION",
	"spoofing":          "UNEXPECTED_UE_LOCATION",
	"ping_pong":         "PING_PONG_ACROSS_CELLS",
	"unknown_anomaly":   "UNCLASSIFIED_ANOMALY",
}

// analytics is the ABNORMAL_BEHAVIOUR part of Nnwdaf_AnalyticsInfo.
func (s *Server) analytics(c *gin.Context) {
	if id := c.Query("event-id"); id != "ABNORMAL_BEHAVIOUR" {
		problem(c, http.StatusBadRequest, "event-id must be ABNORMAL_BEHAVIOUR")
		return
	}
	var target struct {
		AnyUE bool     `json:"anyUe"`
		SUPIs []string `json:"supis"`
	}
	if err := json.Unmarshal([]byte(c.Query("tgt-ue")), &target); err != nil || (!target.AnyUE && len(target.SUPIs) == 0) {
		problem(c, http.StatusBadRequest, `tgt-ue must be {"anyUe":true} or {"supis":["imsi-..."]}`)
		return
	}
	fleet, err := s.Pipeline.Store.Fleet(c)
	if err != nil {
		internal(c, http.StatusInternalServerError, err)
		return
	}
	wanted := map[string]bool{}
	for _, supi := range target.SUPIs {
		wanted[supi] = true
	}
	now := s.Now().UTC()
	found := []gin.H{}
	for _, a := range fleet {
		id := exceptionID[a.Verdict]
		if id == "" || !(target.AnyUE || wanted[a.SUPI]) || now.Sub(time.Unix(a.TS, 0)) > freshness {
			continue
		}
		found = append(found, gin.H{
			"supis":      []string{a.SUPI},
			"excep":      gin.H{"excepId": id, "excepLevel": int(100 - a.Trust + 0.5)},
			"confidence": int(a.Confidence*100 + 0.5),
		})
	}
	if len(found) == 0 {
		c.Status(http.StatusNoContent)
		return
	}
	c.JSON(http.StatusOK, gin.H{"timeStampGen": now.Format(time.RFC3339), "abnorBehavrs": found})
}
