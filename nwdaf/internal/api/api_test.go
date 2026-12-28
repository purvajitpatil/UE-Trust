package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/shivsom/ue-trust/nwdaf/internal/metrics"
	"github.com/shivsom/ue-trust/nwdaf/internal/store"
	"github.com/shivsom/ue-trust/nwdaf/internal/trust"
)

// fakeScorer calls more than two sync failures brute force and records its input.
type fakeScorer struct {
	lengths []int
	prevs   []*float64
}

func (f *fakeScorer) Score(_ context.Context, _ string, ws []trust.Window, prev *float64) (*trust.Assessment, error) {
	f.lengths, f.prevs = append(f.lengths, len(ws)), append(f.prevs, prev)
	if ws[len(ws)-1].Counters["auth_sync_failures"] > 2 {
		return &trust.Assessment{Verdict: "brute_force", Level: "untrusted", Trust: 20, Confidence: 0.9}, nil
	}
	return &trust.Assessment{Verdict: "normal", Level: "trusted", Trust: 80, Confidence: 1}, nil
}

func setup(token string) (*gin.Engine, *fakeScorer) {
	gin.SetMode(gin.TestMode)
	reg, f := prometheus.NewRegistry(), &fakeScorer{}
	p := &trust.Pipeline{Store: store.NewMemory(), Scorer: f, Observer: metrics.New(reg)}
	r := gin.New()
	(&Server{Pipeline: p, Token: token, Now: func() time.Time { return time.Unix(1100, 0) }}).Register(r, reg)
	return r, f
}

func window(supi string, ts, syncFailures int) string {
	m := map[string]any{"supi": supi, "ts": ts, "source": "synthetic"}
	for _, c := range trust.Counters {
		m[c] = 0
	}
	m["auth_sync_failures"] = syncFailures
	b, _ := json.Marshal(m)
	return string(b)
}

func do(r http.Handler, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func post(r http.Handler, windows ...string) *httptest.ResponseRecorder {
	return do(r, "POST", "/telemetry/v1/windows", `{"windows":[`+strings.Join(windows, ",")+`]}`)
}

func want(t *testing.T, w *httptest.ResponseRecorder, status int, parts ...string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	for _, p := range parts {
		if !strings.Contains(w.Body.String(), p) {
			t.Fatalf("missing %q in %s", p, w.Body)
		}
	}
}

func TestIngestOrdersAndDeduplicates(t *testing.T) {
	r, f := setup("")
	want(t, post(r, window("imsi-208930000000001", 1020, 0), window("imsi-208930000000001", 1010, 0)), 200, `"scored":2`)
	want(t, post(r, window("imsi-208930000000001", 1020, 0)), 200, `"scored":0`, `"skipped":1`)
	if f.prevs[0] != nil || f.prevs[1] == nil || *f.prevs[1] != 80 {
		t.Fatal("previous trust was not carried forward")
	}
	if fmt.Sprint(f.lengths) != "[1 2]" {
		t.Fatalf("history lengths %v", f.lengths)
	}
}

func TestHistoryIsCapped(t *testing.T) {
	r, f := setup("")
	for i := 1; i <= trust.History+5; i++ {
		want(t, post(r, window("imsi-208930000000001", 1000+i, 0)), 200)
	}
	if got := f.lengths[len(f.lengths)-1]; got != trust.History {
		t.Fatalf("model received %d windows, want %d", got, trust.History)
	}
}

func TestIngestRejectsBadInput(t *testing.T) {
	r, _ := setup("")
	good := window("imsi-208930000000001", 1010, 0)
	for name, body := range map[string]string{
		"not json":        `{`,
		"empty":           `{"windows":[]}`,
		"bad supi":        `{"windows":[` + strings.Replace(good, "imsi-", "$where", 1) + `]}`,
		"negative":        `{"windows":[` + strings.Replace(good, `"dl_bytes":0`, `"dl_bytes":-1`, 1) + `]}`,
		"missing counter": `{"windows":[` + strings.Replace(good, `"dl_bytes":0,`, ``, 1) + `]}`,
		"unknown counter": `{"windows":[` + strings.Replace(good, `"dl_bytes"`, `"other"`, 1) + `]}`,
		"no source":       `{"windows":[` + strings.Replace(good, `synthetic`, `real`, 1) + `]}`,
	} {
		if w := do(r, "POST", "/telemetry/v1/windows", body); w.Code != 400 {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
}

func TestAnalytics(t *testing.T) {
	r, _ := setup("")
	want(t, post(r, window("imsi-208930000000001", 1010, 0), window("imsi-208930000000002", 1010, 5),
		window("imsi-208930000000003", 500, 5)), 200) // 003 is ten minutes old
	q := func(target string) *httptest.ResponseRecorder {
		return do(r, "GET", "/nnwdaf-analyticsinfo/v1/analytics?event-id=ABNORMAL_BEHAVIOUR&tgt-ue="+url.QueryEscape(target), "")
	}
	w := q(`{"anyUe":true}`)
	want(t, w, 200, `"excepId":"TOO_FREQUENT_SERVICE_ACCESS"`, `"excepLevel":80`, "0000000002")
	if strings.Contains(w.Body.String(), "0000000003") {
		t.Fatal("a stale assessment was reported")
	}
	want(t, q(`{"supis":["imsi-208930000000001"]}`), 204)
	want(t, q(`{}`), 400)
	want(t, do(r, "GET", "/nnwdaf-analyticsinfo/v1/analytics?event-id=UE_MOBILITY", ""), 400)
}

func TestToken(t *testing.T) {
	r, _ := setup("secret")
	want(t, do(r, "GET", "/trust/v1/ues", ""), 401)
	want(t, do(r, "GET", "/healthz", ""), 200)
	req := httptest.NewRequest("GET", "/trust/v1/ues", nil)
	req.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	want(t, w, 200)
}

func TestLevelGauge(t *testing.T) {
	r, _ := setup("")
	post(r, window("imsi-208930000000001", 1010, 0))
	post(r, window("imsi-208930000000001", 1020, 5))
	want(t, do(r, "GET", "/metrics", ""), 200, `uetrust_ues{level="trusted"} 0`,
		`uetrust_ues{level="untrusted"} 1`, `uetrust_level_changes_total{to="untrusted"} 1`)
	want(t, do(r, "GET", "/trust/v1/ues/imsi-208930000000001", ""), 200, `"verdict":"brute_force"`)
	want(t, do(r, "GET", "/trust/v1/ues/imsi-1", ""), 404)
}
