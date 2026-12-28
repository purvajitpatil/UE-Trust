package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/purvajitpatil/UE-Trust/nwdaf/internal/trust"
)

// Timescale keeps the long-term history for SQL analysis.
type Timescale struct{ pool *pgxpool.Pool }

const schema = `
CREATE EXTENSION IF NOT EXISTS timescaledb;
CREATE TABLE IF NOT EXISTS trust_history (
  time     timestamptz NOT NULL,
  supi     text        NOT NULL,
  source   text        NOT NULL,
  verdict  text        NOT NULL,
  level    text        NOT NULL,
  trust    double precision NOT NULL,
  risk     double precision NOT NULL,
  anomaly  double precision NOT NULL,
  counters jsonb       NOT NULL,
  reasons  jsonb       NOT NULL,
  PRIMARY KEY (supi, time)
);
SELECT create_hypertable('trust_history', 'time', if_not_exists => TRUE);`

func NewTimescale(ctx context.Context, url string) (*Timescale, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, schema); err != nil {
		pool.Close()
		return nil, err
	}
	return &Timescale{pool}, nil
}

func (t *Timescale) Close() { t.pool.Close() }

func (t *Timescale) Write(ctx context.Context, a trust.Assessment) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	counters, err := json.Marshal(a.Counters)
	if err != nil {
		return err
	}
	reasons, err := json.Marshal(a.Reasons)
	if err != nil {
		return err
	}
	_, err = t.pool.Exec(ctx, `INSERT INTO trust_history VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`,
		time.Unix(a.TS, 0), a.SUPI, a.Source, a.Verdict, a.Level, a.Trust, a.Risk, a.Anomaly, counters, reasons)
	return err
}
