// Package api serves the NWDAF's HTTP interfaces.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/shivsom/ue-trust/nwdaf/internal/trust"
)

const (
	maxBody    = 16 << 20
	maxWindows = 5000
	// freshness is how long an assessment stands for a UE's current behaviour.
	freshness = 5 * time.Minute
)

type Server struct {
	Pipeline *trust.Pipeline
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
	g := r.Group("", s.auth)
	g.POST("/telemetry/v1/windows", s.ingest)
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

func (s *Server) ingest(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)
	var body struct {
		Windows []map[string]any `json:"windows"`
	}
	if err := json.NewDecoder(c.Request.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			problem(c, http.StatusRequestEntityTooLarge, "send fewer windows")
			return
		}
		problem(c, http.StatusBadRequest, err.Error())
		return
	}
	if n := len(body.Windows); n == 0 || n > maxWindows {
		problem(c, http.StatusBadRequest, "send between 1 and "+strconv.Itoa(maxWindows)+" windows")
		return
	}
	windows := make([]trust.Window, len(body.Windows))
	for i, raw := range body.Windows {
		w, err := trust.ParseWindow(raw)
		if err != nil {
			problem(c, http.StatusBadRequest, "window "+strconv.Itoa(i)+": "+err.Error())
			return
		}
		windows[i] = w
	}
	scored, skipped, err := s.Pipeline.Ingest(c, windows)
	if err != nil {
		internal(c, http.StatusBadGateway, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scored": scored, "skipped": skipped})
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
	windows, err := s.Pipeline.Store.Recent(c, supi, limit)
	if err != nil {
		internal(c, http.StatusInternalServerError, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"supi": supi, "history": history, "windows": windows})
}

// The nearest TS 29.520 ExceptionId for each verdict. The enumeration has no
// value for identity theft or failed authentication; it is extensible, so an
// unclassified anomaly gets a value of our own.
var exceptionID = map[string]string{
	"brute_force":     "TOO_FREQUENT_SERVICE_ACCESS",
	"spoofing":        "UNEXPECTED_UE_LOCATION",
	"unknown_anomaly": "UNCLASSIFIED_ANOMALY",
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
