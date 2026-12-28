package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/purvajitpatil/ue-trust/nwdaf/internal/core"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/metrics"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/store"
	"github.com/purvajitpatil/ue-trust/nwdaf/internal/trust"
)

const (
	ue1 = "imsi-208930000000001"
	ue2 = "imsi-208930000000002"
	now = 1000
)

// fakeScorer calls more than two failed authentications brute force and
// records its input.
type fakeScorer struct {
	mu    sync.Mutex
	calls []string
	prev  *float64
}

func (f *fakeScorer) Score(_ context.Context, supi string, end int64, events []trust.Event, prev *float64) (*trust.Assessment, error) {
	names, fails := []string{}, 0
	for _, e := range events {
		names = append(names, e.Event)
		if e.Event == "AUTH_FAIL" {
			fails++
		}
	}
	f.mu.Lock() // UEs are scored in parallel
	defer f.mu.Unlock()
	f.calls, f.prev = append(f.calls, fmt.Sprint(end, names)), prev
	if fails > 2 {
		return &trust.Assessment{Verdict: "brute_force", Level: "malicious", Trust: 20, Confidence: 0.9}, nil
	}
	return &trust.Assessment{Verdict: "normal", Level: "trusted", Trust: 80, Confidence: 1}, nil
}

type fixture struct {
	*gin.Engine
	*testing.T
	p *trust.Pipeline
	f *fakeScorer
	c *core.Core
}

func setup(t *testing.T, token string, c *core.Core) *fixture {
	gin.SetMode(gin.TestMode)
	reg, f := prometheus.NewRegistry(), &fakeScorer{}
	clock := func() time.Time { return time.Unix(now, 0) }
	p := &trust.Pipeline{Store: store.NewMemory(), Scorer: f, Observer: metrics.New(reg), Now: clock}
	r := gin.New()
	(&Server{Pipeline: p, Core: c, Token: token, Now: clock}).Register(r, reg)
	return &fixture{r, t, p, f, c}
}

func event(supi, name string, ts float64) string {
	return fmt.Sprintf(`{"supi":%q,"event":%q,"ts":%g,"cell":"000000010","source":"synthetic"}`, supi, name, ts)
}

func (x *fixture) do(method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	x.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func (x *fixture) post(events ...string) *httptest.ResponseRecorder {
	return x.do("POST", "/telemetry/v1/events", `{"events":[`+strings.Join(events, ",")+`]}`)
}

func (x *fixture) tick(end int64) {
	x.Helper()
	if err := x.p.Tick(context.Background(), end); err != nil {
		x.Fatal(err)
	}
}

func (x *fixture) want(w *httptest.ResponseRecorder, status int, parts ...string) {
	x.Helper()
	if w.Code != status {
		x.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	for _, p := range parts {
		if !strings.Contains(w.Body.String(), p) {
			x.Fatalf("missing %q in %s", p, w.Body)
		}
	}
}

func TestWindows(t *testing.T) {
	x := setup(t, "", nil)
	// Out of order, and one that belongs to the next window.
	x.want(x.post(event(ue1, "REG_ACCEPT", 992), event(ue1, "REG_REQ", 991), event(ue1, "LOC_UPDATE", 996)), 200, `"accepted":3`)
	x.tick(995)
	if x.f.prev != nil {
		t.Fatal("a new UE has no previous trust")
	}
	x.tick(995) // a window is scored once
	x.tick(1000)
	if x.f.prev == nil || *x.f.prev != 80 {
		t.Fatal("previous trust was not carried forward")
	}
	if got := fmt.Sprint(x.f.calls); got != "[995 [REG_REQ REG_ACCEPT] 1000 [REG_REQ REG_ACCEPT LOC_UPDATE]]" {
		t.Fatal(got)
	}
	// Scored for LookBackSeconds after the last event, then left alone.
	x.tick(1295)
	x.tick(1300)
	if len(x.f.calls) != 3 {
		t.Fatal(x.f.calls)
	}
}

func TestResume(t *testing.T) {
	x := setup(t, "", nil)
	x.want(x.post(event(ue1, "LOC_UPDATE", 990)), 200)
	again := &trust.Pipeline{Store: x.p.Store, Scorer: x.f, Observer: x.p.Observer, Now: x.p.Now}
	if err := again.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := again.Tick(context.Background(), 1000); err != nil || len(x.f.calls) != 1 {
		t.Fatal(err, x.f.calls)
	}
}

func TestIngestRejectsBadInput(t *testing.T) {
	x := setup(t, "", nil)
	good := event(ue1, "REG_REQ", 990)
	for name, body := range map[string]string{
		"not json":      `{`,
		"empty":         `{"events":[]}`,
		"bad supi":      `{"events":[` + strings.Replace(good, "imsi-", "$where", 1) + `]}`,
		"unknown event": `{"events":[` + strings.Replace(good, "REG_REQ", "OTHER", 1) + `]}`,
		"bad cell":      `{"events":[` + strings.Replace(good, "000000010", "<b>", 1) + `]}`,
		"no source":     `{"events":[` + strings.Replace(good, "synthetic", "real", 1) + `]}`,
		"no time":       `{"events":[` + strings.Replace(good, "990", "0", 1) + `]}`,
	} {
		if w := x.do("POST", "/telemetry/v1/events", body); w.Code != 400 {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
	x.want(x.post(event(ue1, "REG_REQ", 100)), 422, "too old")
	x.want(x.post(event(ue1, "REG_REQ", 100), good), 200, `"accepted":1`, `"stale":1`)
}

func attacked(x *fixture) {
	x.post(event(ue1, "REG_REQ", 990), event(ue2, "AUTH_FAIL", 991), event(ue2, "AUTH_FAIL", 992), event(ue2, "AUTH_FAIL", 993))
	x.tick(995)
}

func TestAnalytics(t *testing.T) {
	x := setup(t, "", nil)
	attacked(x)
	q := func(target string) *httptest.ResponseRecorder {
		return x.do("GET", "/nnwdaf-analyticsinfo/v1/analytics?event-id=ABNORMAL_BEHAVIOUR&tgt-ue="+url.QueryEscape(target), "")
	}
	x.want(q(`{"anyUe":true}`), 200, `"excepId":"TOO_FREQUENT_SERVICE_ACCESS"`, `"excepLevel":80`, ue2)
	x.want(q(`{"supis":["`+ue1+`"]}`), 204)
	x.want(q(`{}`), 400)
	x.want(x.do("GET", "/nnwdaf-analyticsinfo/v1/analytics?event-id=UE_MOBILITY", ""), 400)
}

func TestToken(t *testing.T) {
	x := setup(t, "secret", nil)
	x.want(x.do("GET", "/trust/v1/ues", ""), 401)
	x.want(x.do("POST", "/nwdaf/command", "{}"), 401)
	x.want(x.do("GET", "/healthz", ""), 200)
	req := httptest.NewRequest("GET", "/trust/v1/ues", nil)
	req.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	x.ServeHTTP(w, req)
	x.want(w, 200)
}

func TestLevelsAndHistory(t *testing.T) {
	x := setup(t, "", nil)
	attacked(x)
	x.post(event(ue1, "AUTH_FAIL", 996), event(ue1, "AUTH_FAIL", 997), event(ue1, "AUTH_FAIL", 998))
	x.tick(1000)
	x.want(x.do("GET", "/metrics", ""), 200, `uetrust_ues{level="trusted"} 0`,
		`uetrust_ues{level="malicious"} 2`, `uetrust_level_changes_total{to="malicious"} 1`,
		`uetrust_events_total{event="AUTH_FAIL",source="synthetic"} 6`)
	x.want(x.do("GET", "/trust/v1/ues/"+ue1, ""), 200, `"verdict":"brute_force"`, `"cell":"000000010"`)
	x.want(x.do("GET", "/trust/v1/ues/imsi-1", ""), 404)
}

// fakeCore stands in for the NRF, AMF and SMF.
type fakeCore struct {
	*httptest.Server
	requests []string
	bodies   map[string]map[string]any
}

func newFakeCore() *fakeCore {
	f := &fakeCore{bodies: map[string]map[string]any{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/nnrf-nfm") {
			path = "/nrf"
		}
		f.requests = append(f.requests, r.Method+" "+path+" "+r.Header.Get("Authorization"))
		if r.Header.Get("Content-Type") == "application/json" {
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.bodies[r.Method+" "+path] = body
		}
		switch r.Method + " " + path {
		case "POST /oauth2/token":
			_ = r.ParseForm()
			_, _ = fmt.Fprintf(w, `{"access_token":"for-%s"}`, r.Form.Get("scope"))
		case "POST /amf/subscriptions":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"subscriptionId":"1"}`))
		case "POST /smf/subscriptions":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"subId":"7"}`))
		default:
			w.WriteHeader(204)
		}
	}))
	return f
}

func TestCoreSubscriptions(t *testing.T) {
	f := newFakeCore()
	defer f.Close()
	c := core.New(core.Config{NRF: f.URL, AMF: f.URL + "/amf", SMF: f.URL + "/smf",
		AMFEvents: []string{"LOCATION_REPORT"}, SMFEvents: []string{"PDU_SES_EST"}}, "http://127.0.0.1:8090")
	x := setup(t, "", c)
	ctx := context.Background()

	amf := `{"notifyCorrelationId":"%s","reportList":[%s]}`
	x.want(x.do("POST", "/nnwdaf-amfEvents", fmt.Sprintf(amf, "", "")), 404) // nobody subscribed
	x.want(x.do("GET", "/status", ""), 200, `"amf":false`)
	c.Run(ctx)
	x.want(x.do("GET", "/status", ""), 200, `"amf":true`, `"smf":true`, `"nrf":true`)
	if got := strings.Join(f.requests, "\n"); got != `PUT /nrf 
POST /oauth2/token 
POST /amf/subscriptions Bearer for-namf-evts
POST /oauth2/token 
POST /smf/subscriptions Bearer for-nsmf-event-exposure` {
		t.Fatal(got)
	}
	sub := f.bodies["POST /amf/subscriptions"]["subscription"].(map[string]any)
	if sub["eventNotifyUri"] != "http://127.0.0.1:8090/nnwdaf-amfEvents" || sub["anyUE"] != true {
		t.Fatal(sub)
	}
	id := sub["notifyCorrelationId"].(string)
	smfID := f.bodies["POST /smf/subscriptions"]["notifId"].(string)

	// Bodies as the testbed's patched AMF and SMF build them: zero timestamps,
	// a null state, and non-3GPP access listed as idle.
	loc := `"location":{"nrLocation":{"tai":{"tac":"000004"},"ncgi":{"plmnId":{"mcc":"208","mnc":"93"},"nrCellId":"000000030"}}}`
	base := `"timeStamp":"0001-01-01T00:00:00Z","anyUe":true,"supi":"` + ue1 + `","gpsi":"09000001"`
	for _, report := range []string{
		`{"type":"REGISTRATION_STATE_REPORT","state":{"active":true},` + base + `,` + loc + `,"numberOfUes":1}`,
		`{"type":"CONNECTIVITY_STATE_REPORT","state":null,` + base + `,"cmInfoList":[{"cmState":"CONNECTED","accessType":"3GPP_ACCESS"},{"cmState":"IDLE","accessType":"NON_3GPP_ACCESS"}]}`,
		`{"type":"LOCATION_REPORT","state":null,` + base + `,` + loc + `}`,
		`{"type":"REGISTRATION_STATE_REPORT","state":{"active":false},` + base + `}`,
		`{"type":"TIMEZONE_REPORT","state":null,` + base + `}`,
	} {
		x.want(x.do("POST", "/nnwdaf-amfEvents", fmt.Sprintf(amf, id, report)), 204)
	}
	x.want(x.do("POST", "/nnwdaf-smfEvents", `{"notifId":"`+smfID+`","eventNotifs":[{"event":"PDU_SES_EST","timeStamp":"0001-01-01T00:00:00Z","supi":"`+ue1+`","pduSeId":1}]}`), 204)
	x.want(x.do("POST", "/nnwdaf-amfEvents", fmt.Sprintf(amf, smfID, "")), 404) // wrong correlation id
	x.tick(now)
	if got := fmt.Sprint(x.f.calls); got != "[1000 [REG_ACCEPT CM_CONNECTED LOC_UPDATE DEREG_REQ PDU_EST]]" {
		t.Fatal(got)
	}
	x.want(x.do("GET", "/trust/v1/ues/"+ue1, ""), 200, `"cell":"000000030"`, `"source":"testbed"`)

	x.want(x.do("POST", "/nwdaf/command", `{"action":"unsubscribe","target":"amf"}`), 200, `"amf":false`)
	x.want(x.do("POST", "/nnwdaf-amfEvents", fmt.Sprintf(amf, id, "")), 404)
	x.want(x.do("POST", "/nwdaf/command", `{"action":"subscribe","target":"amf"}`), 200, `"amf":true`)
	x.want(x.do("POST", "/nwdaf/command", `{"action":"subscribe","target":"upf"}`), 400)
	c.Close(ctx)
	last := strings.Join(f.requests[len(f.requests)-5:], "\n")
	for _, want := range []string{"DELETE /amf/subscriptions/1 ", "DELETE /smf/subscriptions/7 ", "DELETE /nrf"} {
		if !strings.Contains(last, want) {
			t.Fatalf("missing %q in\n%s", want, last)
		}
	}
}
