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
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/purvajitpatil/ue-trust/nwdaf/internal/api"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/config"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/core"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/metrics"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/store"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/trust"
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

	if err := p.Resume(ctx); err != nil {
		return err
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	if err := r.SetTrustedProxies(nil); err != nil {
		return err
	}
	server := &api.Server{Pipeline: p, Token: k.Token}
	if k.Core.AMF != "" || k.Core.SMF != "" {
		server.Core = core.New(k.Core, k.SBI.URI)
	}
	server.Register(r, reg)

	srv := &http.Server{
		Addr:              net.JoinHostPort(k.SBI.BindingIPv4, strconv.Itoa(k.SBI.Port)),
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
	}
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	slog.Info("nwdaf listening", "address", srv.Addr, "timescale", p.Sink != nil, "core", server.Core != nil)
	var work sync.WaitGroup
	work.Go(func() { p.Run(ctx) })
	if server.Core != nil { // after the listener, so that no notification is missed
		work.Go(func() { server.Core.Run(ctx) })
	}
	work.Go(func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if server.Core != nil {
			server.Core.Close(grace)
		}
		_ = srv.Shutdown(grace)
	})
	err = srv.Serve(listener)
	stop() // also ends the workers if the server failed
	work.Wait()
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
