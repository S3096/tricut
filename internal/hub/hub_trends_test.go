package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestStore_TrendsDeltaAndRegressionWebhook(t *testing.T) {
	var fired atomic.Int32
	var gotPayload map[string]any
	done := make(chan struct{}, 1)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		fired.Add(1)
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	h, store, err := NewHandler(Options{
		DataDir:           t.TempDir(),
		RegressionWebhook: whSrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	_ = store.AddReport(FleetReport{Node: "ci-runner-1", Score: 92, Grade: "A", Findings: 1, TrifectaChains: 0})
	_ = store.AddReport(FleetReport{Node: "ci-runner-1", Score: 64, Grade: "D", Findings: 5, TrifectaChains: 2})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected regression webhook to fire on score drop")
	}
	if fired.Load() != 1 || gotPayload["event"] != "tricut.fleet.regression" {
		t.Fatalf("unexpected webhook payload: %+v", gotPayload)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/hub/trends", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/hub/trends status=%d", rec.Code)
	}
	var resp struct {
		Trends []NodeTrend `json:"trends"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Trends) != 1 || resp.Trends[0].ScoreDelta != -28 || len(resp.Trends[0].History) != 2 {
		t.Fatalf("unexpected trends response: %+v", resp.Trends)
	}
}

func TestNewHandlerRejectsSSRFRegressionWebhook(t *testing.T) {
	if _, _, err := NewHandler(Options{
		DataDir:           t.TempDir(),
		RegressionWebhook: "http://169.254.169.254/latest/meta-data/",
	}); err == nil {
		t.Fatalf("expected NewHandler to reject cloud metadata SSRF webhook URL")
	}
}
