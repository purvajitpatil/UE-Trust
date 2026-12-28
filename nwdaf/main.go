// Command nwdaf serves UE trust analytics.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/shivsom/ue-trust/nwdaf/internal/api"
	"github.com/shivsom/ue-trust/nwdaf/internal/config"
	"github.com/shivsom/ue-trust/nwdaf/internal/metrics"
	"github.com/shivsom/ue-trust/nwdaf/internal/store"
	"github.com/shivsom/ue-trust/nwdaf/internal/trust"
)

func main() {
	path := flag.String("c", "nwdafcfg.yaml", "configuration file")
	flag.Parse()
	if err := run(*path); err != nil {
		slog.Error("nwdaf stopped", "error", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	k := cfg.Configuration
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.NewMongo(ctx, k.MongoDB.URL, k.MongoDB.Name, time.Duration(k.MongoDB.RetentionHours)*time.Hour)
	if err != nil {
		return err
	}
	defer db.Close(context.Background())
	fleet, err := db.Fleet(ctx)
	if err != nil {
		return err
	}
	reg := prometheus.NewRegistry()
	m := metrics.New(reg)
	m.Seed(fleet)

	p := &trust.Pipeline{Store: db, Scorer: trust.NewHTTPScorer(k.MLService), Observer: m}
	if k.Timescale.URL != "" {
		ts, err := store.NewTimescale(ctx, k.Timescale.URL)
		if err != nil {
			return err
		}
		defer ts.Close()
		p.Sink = ts
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	if err := r.SetTrustedProxies(nil); err != nil {
		return err
	}
	(&api.Server{Pipeline: p, Token: k.Token}).Register(r, reg)

	srv := &http.Server{
		Addr:              net.JoinHostPort(k.SBI.BindingIPv4, strconv.Itoa(k.SBI.Port)),
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(grace)
	}()
	slog.Info("nwdaf listening", "address", srv.Addr, "timescale", p.Sink != nil)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
