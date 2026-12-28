package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config names the core's functions. An empty URL leaves that one out.
type Config struct {
	NRF       string   `yaml:"nrf"`
	AMF       string   `yaml:"amf"` // the event service, including its path
	SMF       string   `yaml:"smf"`
	AMFEvents []string `yaml:"amfEvents"`
	SMFEvents []string `yaml:"smfEvents"`
	PLMN      struct {
		MCC string `yaml:"mcc"`
		MNC string `yaml:"mnc"`
	} `yaml:"plmn"`
}

// Core keeps this NWDAF's registration and subscriptions.
type Core struct {
	cfg    Config
	self   string // where the core reaches this NWDAF
	id     string
	client *http.Client

	mu         sync.Mutex
	registered bool
	subs       map[string]subscription // by "amf" or "smf"
}

type subscription struct {
	Correlation, ID, url string
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func New(cfg Config, self string) *Core {
	return &Core{cfg: cfg, self: self, id: uuid(), subs: map[string]subscription{},
		client: &http.Client{Timeout: 5 * time.Second}}
}

// Targets lists the functions to subscribe to.
func (c *Core) Targets() []string {
	var out []string
	if c.cfg.AMF != "" {
		out = append(out, "amf")
	}
	if c.cfg.SMF != "" {
		out = append(out, "smf")
	}
	return out
}

// Known reports whether a notification answers one of our subscriptions. The
// random correlation id is what keeps others from posting telemetry here.
func (c *Core) Known(target, correlation string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.subs[target]
	return ok && s.Correlation == correlation
}

// Status describes the connection to the core.
func (c *Core) Status() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]any{"nrf": c.registered}
	for _, t := range c.Targets() {
		_, ok := c.subs[t]
		out[t] = ok
	}
	return out
}

func (c *Core) send(ctx context.Context, method, url, token string, in, out any) (int, error) {
	var body []byte
	var err error
	if in != nil {
		body, err = json.Marshal(in)
	}
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return c.do(req, out)
}

func (c *Core) do(req *http.Request, out any) (int, error) {
	res, err := c.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode >= 300 {
		return res.StatusCode, fmt.Errorf("%s %s: %s: %.200s", req.Method, req.URL, res.Status, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return res.StatusCode, fmt.Errorf("%s: %w", req.URL, err)
		}
	}
	return res.StatusCode, nil
}

func (c *Core) register(ctx context.Context) error {
	c.mu.Lock()
	done := c.registered
	c.mu.Unlock()
	if done || c.cfg.NRF == "" {
		return nil
	}
	self, err := url.Parse(c.self)
	if err != nil {
		return err
	}
	profile := map[string]any{
		"nfInstanceId": c.id, "nfType": "NWDAF", "nfStatus": "REGISTERED",
		"ipv4Addresses": []string{self.Hostname()},
		"plmnList":      []any{map[string]string{"mcc": c.cfg.PLMN.MCC, "mnc": c.cfg.PLMN.MNC}},
		"nfServices": []any{map[string]any{
			"serviceInstanceId": "analytics", "serviceName": "nnwdaf-analyticsinfo",
			"versions": []any{map[string]string{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}},
			"scheme":   self.Scheme, "nfServiceStatus": "REGISTERED", "apiPrefix": c.self,
		}},
	}
	if _, err := c.send(ctx, http.MethodPut, c.cfg.NRF+"/nnrf-nfm/v1/nf-instances/"+c.id, "", profile, nil); err != nil {
		return fmt.Errorf("NRF registration: %w", err)
	}
	c.mu.Lock()
	c.registered = true
	c.mu.Unlock()
	slog.Info("registered with the NRF", "nfInstanceId", c.id)
	return nil
}

// token asks the NRF for access to a service. Cores with OAuth switched off do
// not need one, so a refusal is only logged; the call that follows then tells.
func (c *Core) token(ctx context.Context, target, scope string) string {
	if c.cfg.NRF == "" {
		return ""
	}
	form := url.Values{"grant_type": {"client_credentials"}, "nfInstanceId": {c.id}, "nfType": {"NWDAF"},
		"targetNfType": {strings.ToUpper(target)}, "scope": {scope}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.NRF+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if _, err := c.do(req, &out); err != nil {
		slog.Warn("no access token", "for", target, "error", err)
	}
	return out.AccessToken
}

var scopes = map[string]string{"amf": "namf-evts", "smf": "nsmf-event-exposure"}

// Subscribe asks the AMF or SMF to report events of all UEs to this NWDAF.
func (c *Core) Subscribe(ctx context.Context, target string) error {
	if err := c.register(ctx); err != nil {
		slog.Warn("continuing without the NRF", "error", err) // enough for a core without OAuth
	}
	s := subscription{Correlation: uuid()}
	var created struct {
		SubscriptionID string `json:"subscriptionId"` // AMF
		SubID          string `json:"subId"`          // SMF
	}
	var base string
	var body any
	if target == "amf" {
		base = c.cfg.AMF
		events := make([]map[string]any, len(c.cfg.AMFEvents))
		for i, e := range c.cfg.AMFEvents {
			events[i] = map[string]any{"type": e, "immediateFlag": false}
		}
		body = map[string]any{"subscription": map[string]any{
			"eventList": events, "eventNotifyUri": c.self + "/nnwdaf-amfEvents",
			"notifyCorrelationId": s.Correlation, "nfId": c.id, "anyUE": true}}
	} else {
		base = c.cfg.SMF
		events := make([]map[string]any, len(c.cfg.SMFEvents))
		for i, e := range c.cfg.SMFEvents {
			events[i] = map[string]any{"event": e}
		}
		body = map[string]any{"eventSubs": events, "notifUri": c.self + "/nnwdaf-smfEvents",
			"notifId": s.Correlation, "anyUeInd": true}
	}
	s.url = strings.TrimRight(base, "/") + "/subscriptions"

	// Known before the request: the first notification may overtake the answer.
	c.mu.Lock()
	_, exists := c.subs[target]
	if !exists {
		c.subs[target] = s
	}
	c.mu.Unlock()
	if exists {
		return nil
	}
	_, err := c.send(ctx, http.MethodPost, s.url, c.token(ctx, target, scopes[target]), body, &created)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		delete(c.subs, target)
		return err
	}
	s.ID = created.SubscriptionID + created.SubID
	c.subs[target] = s
	slog.Info("subscribed", "to", target, "subscription", s.ID)
	return nil
}

// Unsubscribe ends a subscription, if there is one.
func (c *Core) Unsubscribe(ctx context.Context, target string) error {
	c.mu.Lock()
	s, ok := c.subs[target]
	delete(c.subs, target)
	c.mu.Unlock()
	if !ok || s.ID == "" {
		return nil
	}
	_, err := c.send(ctx, http.MethodDelete, s.url+"/"+url.PathEscape(s.ID), c.token(ctx, target, scopes[target]), nil, nil)
	return err
}

// Run subscribes to everything configured, retrying while the core starts up.
func (c *Core) Run(ctx context.Context) {
	wait := 2 * time.Second
	for {
		failed := false
		for _, t := range c.Targets() {
			if err := c.Subscribe(ctx, t); err != nil && ctx.Err() == nil {
				failed = true
				slog.Warn("not subscribed yet", "to", t, "retry_in", wait, "error", err)
			}
		}
		if !failed {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

// Close unsubscribes and deregisters.
func (c *Core) Close(ctx context.Context) {
	for _, t := range c.Targets() {
		if err := c.Unsubscribe(ctx, t); err != nil {
			slog.Warn("could not unsubscribe", "from", t, "error", err)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.registered {
		_, err := c.send(ctx, http.MethodDelete, c.cfg.NRF+"/nnrf-nfm/v1/nf-instances/"+c.id, "", nil, nil)
		if err != nil {
			slog.Warn("could not deregister from the NRF", "error", err)
		}
		c.registered = false
	}
}
