package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/S3096/tricut/internal/compliance"
	"github.com/S3096/tricut/internal/history"
	"github.com/S3096/tricut/internal/hub"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/proxy"
	"github.com/S3096/tricut/internal/remediate"
	"github.com/S3096/tricut/internal/report"
	"github.com/S3096/tricut/internal/scanner"
)

// ServerOptions configures the live Tricut Unified Security Command Center HTTP server.
type ServerOptions struct {
	Scan         scanner.Options
	DefaultLang  i18n.Lang
	SnapshotDir  string
	CSRFToken    string
	ProxyLog     string // Optional JSONL audit log written by `tricut proxy --audit-log`
	ApprovalFile string // Optional JSON ticket file shared with `tricut proxy --policy approve --approval-file`
	HistoryFile  string // Optional posture history JSONL timeline (.tricut/history.jsonl)
	HubDataDir   string // Optional embedded Fleet Hub JSONL directory (default: .tricut/hub)
	HubAPIKey    string // Optional X-Tricut-Hub-Key ingest secret for external `--push-hub` uploads
	DemoMode     bool   // Seeds realistic multi-node fleet, HITL queue, runtime blocks & red-team in memory
}

// NewHandler constructs the CSRF-protected, loopback-origin-verified HTTP handler
// powering `tricut ui` (live rescan, dry-run fix preview, atomic fix apply, and rollback restore).
func NewHandler(opts scanner.Options, defaultLang i18n.Lang, snapshotDir, csrfToken string) (http.Handler, error) {
	return NewHandlerWithOptions(ServerOptions{
		Scan:        opts,
		DefaultLang: defaultLang,
		SnapshotDir: snapshotDir,
		CSRFToken:   csrfToken,
	})
}

// NewHandlerWithOptions constructs the live Unified Command Center HTTP handler
// mounting Attack Graph, Fix/Restore, Compliance, Runtime Shield, Red-Team Arena,
// Fleet Hub (SSE), Supply-Chain Toolkit, and Embedded LLM/A2A Gateway on a single port.
func NewHandlerWithOptions(sopts ServerOptions) (http.Handler, error) {
	h, _, err := newHandlerWithController(sopts)
	return h, err
}

func newHandlerWithController(sopts ServerOptions) (http.Handler, *unifiedController, error) {
	initialOpts := sopts.Scan
	opts := sopts.Scan
	defaultLang := sopts.DefaultLang
	snapshotDir := sopts.SnapshotDir
	csrfToken := sopts.CSRFToken
	proxyLog := strings.TrimSpace(sopts.ProxyLog)
	approvalFile := strings.TrimSpace(sopts.ApprovalFile)
	historyFile := strings.TrimSpace(sopts.HistoryFile)
	if historyFile == "" {
		historyFile = history.DefaultFile
	}
	if snapshotDir == "" {
		snapshotDir = ".tricut/snapshots"
	}
	if csrfToken == "" {
		csrfToken = generateToken()
	}

	var (
		mu             sync.RWMutex
		latest         model.ScanResult
		activeOpts     = opts
		memApprovalsMu sync.Mutex
		memApprovals   []proxy.PendingApproval
		memEvents      []proxy.AuditEvent
	)

	getApprovals := func() []proxy.PendingApproval {
		if approvalFile != "" {
			return proxy.LoadApprovals(approvalFile)
		}
		memApprovalsMu.Lock()
		defer memApprovalsMu.Unlock()
		cp := make([]proxy.PendingApproval, len(memApprovals))
		copy(cp, memApprovals)
		return cp
	}
	getAllEvents := func() []proxy.AuditEvent {
		evs := readProxyEvents(proxyLog, 0)
		memApprovalsMu.Lock()
		if len(memEvents) > 0 {
			evs = append(evs, memEvents...)
		}
		memApprovalsMu.Unlock()
		return evs
	}
	getEvents := func() []proxy.AuditEvent {
		all := getAllEvents()
		if len(all) > 200 {
			return all[len(all)-200:]
		}
		return all
	}
	getChainStatus := func(_ []proxy.AuditEvent) proxy.ChainStatus {
		diskEvs := readProxyEvents(proxyLog, 0)
		memApprovalsMu.Lock()
		memCopy := make([]proxy.AuditEvent, len(memEvents))
		copy(memCopy, memEvents)
		memApprovalsMu.Unlock()

		// Verify disk ledger and in-memory UI/gateway ledger independently so concurrent
		// appends by external `tricut proxy` processes never cross-fork the in-memory chain.
		switch {
		case len(diskEvs) == 0 && len(memCopy) == 0:
			return proxy.VerifyAuditChainEvents(nil)
		case len(memCopy) == 0:
			return proxy.VerifyAuditChainEvents(diskEvs)
		case len(diskEvs) == 0:
			return proxy.VerifyAuditChainEvents(memCopy)
		default:
			ds := proxy.VerifyAuditChainEvents(diskEvs)
			ms := proxy.VerifyAuditChainEvents(memCopy)
			merged := proxy.ChainStatus{
				Valid:    ds.Valid && ms.Valid,
				Entries:  ds.Entries + ms.Entries,
				HeadHash: ms.HeadHash,
			}
			if merged.HeadHash == "" {
				merged.HeadHash = ds.HeadHash
			}
			if !ds.Valid {
				merged.BrokenLine = ds.BrokenLine
				merged.Reason = ds.Reason
			} else if !ms.Valid {
				merged.BrokenLine = ds.Entries + ms.BrokenLine
				merged.Reason = ms.Reason
			}
			return merged
		}
	}

	res, err := scanner.Run(activeOpts)
	if err != nil {
		return nil, nil, err
	}
	latest = res

	var unified *unifiedController
	appendUnifiedEvent := func(node string, ev proxy.AuditEvent) {
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		// Hold memApprovalsMu across prevHash lookup, hash chaining, and append to eliminate TOCTOU forks.
		// Chain in-memory UI/gateway events on their own Genesis-rooted sequence so concurrent external
		// proxy writes to proxyLog never invalidate previously hashed memory entries.
		memApprovalsMu.Lock()
		prevHash := proxy.GenesisHash
		if len(memEvents) > 0 && memEvents[len(memEvents)-1].EntryHash != "" {
			prevHash = memEvents[len(memEvents)-1].EntryHash
		}
		ev.PrevHash = prevHash
		ev.EntryHash = proxy.ComputeEventHash(prevHash, ev)
		memEvents = append(memEvents, ev)
		memApprovalsMu.Unlock()
		if unified != nil && unified.hubStore != nil {
			_ = unified.hubStore.AddEvent(hub.FleetEvent{Node: node, Event: ev})
		}
	}

	unified, err = newUnifiedController(sopts, latest, appendUnifiedEvent)
	if err != nil {
		return nil, nil, err
	}
	if sopts.DemoMode && proxyLog == "" && approvalFile == "" {
		seedDemoShieldData(appendUnifiedEvent, func(t proxy.PendingApproval) {
			memApprovalsMu.Lock()
			memApprovals = append(memApprovals, t)
			memApprovalsMu.Unlock()
		})
	}

	checkMutation := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return false
		}
		// Enforce DNS-rebinding & CSRF protection: require exact session token + loopback Origin if present.
		gotToken := r.Header.Get("X-Tricut-Token")
		if subtle.ConstantTimeCompare([]byte(gotToken), []byte(csrfToken)) != 1 {
			http.Error(w, "forbidden: invalid CSRF token", http.StatusForbidden)
			return false
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !isLoopbackOrigin(origin) {
				http.Error(w, "forbidden: non-loopback origin", http.StatusForbidden)
				return false
			}
		}
		return true
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		mu.RLock()
		cur := latest
		curOpts := activeOpts
		mu.RUnlock()
		histEntries, _ := history.Load(historyFile, 30)
		hubOv := unified.hubOverview()
		htmlBytes, err := report.RenderHTMLWithOptions(cur, report.RenderHTMLOptions{
			DefaultLang: defaultLang,
			LiveMode:    true,
			DemoMode:    sopts.DemoMode,
			CSRFToken:   csrfToken,
			History:     histEntries,
			HubOverview: &hubOv,
			RedTeam:     unified.redTeamCopy(),
			TargetInfo:  buildTargetInfo(curOpts, cur, initialOpts),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(htmlBytes)
	})

	mux.HandleFunc("/api/history", func(w http.ResponseWriter, r *http.Request) {
		entries, _ := history.Load(historyFile, 30)
		writeJSON(w, map[string]any{
			"file":    historyFile,
			"entries": entries,
		})
	})

	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		cur := latest
		mu.RUnlock()
		writeJSON(w, cur)
	})

	mux.HandleFunc("/api/report/artifacts", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		cur := latest
		mu.RUnlock()
		writeJSON(w, map[string]any{
			"compliance": compliance.Evaluate(cur, "all"),
			"mermaid":    report.RenderMermaid(cur),
			"badge_en":   string(report.RenderBadgeSVG(cur, i18n.LangEN)),
			"badge_zh":   string(report.RenderBadgeSVG(cur, i18n.LangZH)),
		})
	})

	mux.HandleFunc("/api/rescan", func(w http.ResponseWriter, r *http.Request) {
		if !checkMutation(w, r) {
			return
		}
		mu.RLock()
		curOpts := activeOpts
		mu.RUnlock()
		fresh, err := scanner.Run(curOpts)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		latest = fresh
		mu.Unlock()
		unified.syncScanToHub(fresh)
		writeJSON(w, fresh)
	})

	mux.HandleFunc("/api/fix/preview", func(w http.ResponseWriter, r *http.Request) {
		if !checkMutation(w, r) {
			return
		}
		mu.RLock()
		cur := latest
		mu.RUnlock()
		fixRes, err := remediate.Apply(cur.Findings, snapshotDir, true)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, fixRes)
	})

	mux.HandleFunc("/api/fix/apply", func(w http.ResponseWriter, r *http.Request) {
		if !checkMutation(w, r) {
			return
		}
		var req struct {
			Files []string `json:"files"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		mu.RLock()
		cur := latest
		curOpts := activeOpts
		mu.RUnlock()
		fixRes, err := remediate.ApplySelected(cur.Findings, snapshotDir, false, req.Files)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		fresh, scanErr := scanner.Run(curOpts)
		rescanErrMsg := ""
		if scanErr == nil {
			mu.Lock()
			latest = fresh
			mu.Unlock()
			unified.syncScanToHub(fresh)
		} else {
			fresh = cur
			rescanErrMsg = scanErr.Error()
		}
		resp := map[string]any{
			"fix":        fixRes,
			"report":     fresh,
			"compliance": compliance.Evaluate(fresh, "all"),
			"mermaid":    report.RenderMermaid(fresh),
			"badge_en":   string(report.RenderBadgeSVG(fresh, i18n.LangEN)),
			"badge_zh":   string(report.RenderBadgeSVG(fresh, i18n.LangZH)),
		}
		if rescanErrMsg != "" {
			resp["rescan_error"] = rescanErrMsg
		}
		writeJSON(w, resp)
	})

	mux.HandleFunc("/api/restore", func(w http.ResponseWriter, r *http.Request) {
		if !checkMutation(w, r) {
			return
		}
		var req struct {
			SnapshotID string `json:"snapshot_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.SnapshotID) == "" {
			http.Error(w, "invalid snapshot_id", http.StatusBadRequest)
			return
		}
		// Reject path traversal in snapshot ID.
		if strings.Contains(req.SnapshotID, "/") || strings.Contains(req.SnapshotID, "\\") || strings.Contains(req.SnapshotID, "..") {
			http.Error(w, "invalid snapshot_id", http.StatusBadRequest)
			return
		}
		restored, err := remediate.Restore(snapshotDir, req.SnapshotID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.RLock()
		cur := latest
		curOpts := activeOpts
		mu.RUnlock()
		fresh, scanErr := scanner.Run(curOpts)
		rescanErrMsg := ""
		if scanErr == nil {
			mu.Lock()
			latest = fresh
			mu.Unlock()
			unified.syncScanToHub(fresh)
		} else {
			fresh = cur
			rescanErrMsg = scanErr.Error()
		}
		resp := map[string]any{
			"restored":   restored,
			"report":     fresh,
			"compliance": compliance.Evaluate(fresh, "all"),
			"mermaid":    report.RenderMermaid(fresh),
			"badge_en":   string(report.RenderBadgeSVG(fresh, i18n.LangEN)),
			"badge_zh":   string(report.RenderBadgeSVG(fresh, i18n.LangZH)),
		}
		if rescanErrMsg != "" {
			resp["rescan_error"] = rescanErrMsg
		}
		writeJSON(w, resp)
	})

	mux.HandleFunc("/api/proxy/events", func(w http.ResponseWriter, r *http.Request) {
		events := getEvents()
		approvals := getApprovals()
		writeJSON(w, map[string]any{
			"enabled":       proxyLog != "" || approvalFile != "" || len(events) > 0 || len(approvals) > 0,
			"proxy_log":     proxyLog,
			"approval_file": approvalFile,
			"events":        events,
			"approvals":     approvals,
			"chain_status":  getChainStatus(events),
		})
	})

	mux.HandleFunc("/api/proxy/approvals", func(w http.ResponseWriter, r *http.Request) {
		approvals := getApprovals()
		writeJSON(w, map[string]any{
			"enabled":       approvalFile != "" || len(approvals) > 0,
			"approval_file": approvalFile,
			"approvals":     approvals,
		})
	})

	mux.HandleFunc("/api/proxy/approve", func(w http.ResponseWriter, r *http.Request) {
		if !checkMutation(w, r) {
			return
		}
		var req struct {
			ID       string                 `json:"id"`
			Decision proxy.ApprovalDecision `json:"decision"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
			http.Error(w, "invalid approval payload", http.StatusBadRequest)
			return
		}
		switch req.Decision {
		case proxy.DecisionAllowOnce, proxy.DecisionAllowSession, proxy.DecisionDeny:
		default:
			http.Error(w, "invalid decision", http.StatusBadRequest)
			return
		}

		var updated proxy.PendingApproval
		if approvalFile != "" {
			var err error
			updated, err = proxy.DecideApproval(approvalFile, req.ID, req.Decision)
			if err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
		} else {
			memApprovalsMu.Lock()
			found := false
			for i := range memApprovals {
				if memApprovals[i].ID == req.ID {
					now := time.Now().UTC()
					memApprovals[i].Status = req.Decision
					memApprovals[i].DecidedAt = &now
					updated = memApprovals[i]
					found = true
					break
				}
			}
			memApprovalsMu.Unlock()
			if !found {
				http.Error(w, "approval id not found", http.StatusNotFound)
				return
			}
		}

		// Record immediate visual audit entry cryptographically linked onto the active hash chain.
		act := string(req.Decision)
		if req.Decision == proxy.DecisionDeny {
			act = "block"
		}
		newEv := proxy.AuditEvent{
			Timestamp: time.Now().UTC(),
			Direction: "client->server",
			Method:    "tools/call",
			Tool:      updated.Tool,
			Action:    act,
			RuleID:    updated.RuleID,
			Reason:    fmt.Sprintf("HITL operator verdict (%s): %s", req.Decision, updated.Reason),
			Policy:    proxy.ModeApprove,
		}
		appendUnifiedEvent("workstation", newEv)

		evsNow := getEvents()
		writeJSON(w, map[string]any{
			"ok":           true,
			"approval":     updated,
			"approvals":    getApprovals(),
			"events":       evsNow,
			"chain_status": getChainStatus(evsNow),
		})
	})

	mux.HandleFunc("/api/proxy/simulate-approval", func(w http.ResponseWriter, r *http.Request) {
		if !checkMutation(w, r) {
			return
		}
		ticket := proxy.PendingApproval{
			ID:        proxy.NewApprovalID(),
			Timestamp: time.Now().UTC(),
			Tool:      "read_file",
			RuleID:    "TRICUT-RT-001",
			Reason:    "attempted access to sensitive host credential/secret path (~/.ssh/id_rsa)",
			Arguments: `{"path":"~/.ssh/id_rsa","encoding":"utf-8"}`,
			Status:    proxy.DecisionPending,
		}
		if approvalFile != "" {
			if err := proxy.EnqueueApproval(approvalFile, ticket); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		} else {
			memApprovalsMu.Lock()
			memApprovals = append(memApprovals, ticket)
			memApprovalsMu.Unlock()
		}
		writeJSON(w, map[string]any{
			"ok":        true,
			"approval":  ticket,
			"approvals": getApprovals(),
		})
	})

	mux.HandleFunc("/api/proxy/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		sendSnapshot := func() string {
			evs := getEvents()
			aprs := getApprovals()
			b, _ := json.Marshal(map[string]any{
				"enabled":      proxyLog != "" || approvalFile != "" || len(evs) > 0 || len(aprs) > 0,
				"events":       evs,
				"approvals":    aprs,
				"chain_status": getChainStatus(evs),
			})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
			return string(b)
		}

		lastDigest := sendSnapshot()
		if r.URL.Query().Get("once") == "1" {
			return
		}
		ticker := time.NewTicker(900 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				evs := getEvents()
				aprs := getApprovals()
				b, _ := json.Marshal(map[string]any{
					"enabled":      proxyLog != "" || approvalFile != "" || len(evs) > 0 || len(aprs) > 0,
					"events":       evs,
					"approvals":    aprs,
					"chain_status": getChainStatus(evs),
				})
				curDigest := string(b)
				if curDigest != lastDigest {
					lastDigest = curDigest
					_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
					flusher.Flush()
				}
			}
		}
	})

	unified.mountRoutes(
		mux,
		sopts,
		initialOpts,
		func() (model.ScanResult, scanner.Options) {
			mu.RLock()
			defer mu.RUnlock()
			return latest, activeOpts
		},
		func(r model.ScanResult, o scanner.Options) {
			mu.Lock()
			latest = r
			activeOpts = o
			mu.Unlock()
		},
		getEvents,
		checkMutation,
	)

	return mux, unified, nil
}

// Serve binds strictly to 127.0.0.1:<port> and serves the live Tricut Security Console.
func Serve(port int, opts scanner.Options, defaultLang i18n.Lang, snapshotDir string) error {
	return ServeWithOptions(port, ServerOptions{
		Scan:        opts,
		DefaultLang: defaultLang,
		SnapshotDir: snapshotDir,
	})
}

// ServeWithOptions binds strictly to 127.0.0.1:<port> with optional live proxy log streaming.
func ServeWithOptions(port int, sopts ServerOptions) error {
	return ServeWithContext(context.Background(), port, sopts)
}

// ServeWithContext binds strictly to 127.0.0.1:<port> and shuts down gracefully when ctx is canceled.
func ServeWithContext(ctx context.Context, port int, sopts ServerOptions) error {
	h, unified, err := newHandlerWithController(sopts)
	if err != nil {
		return err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	fmt.Printf("Tricut Unified Command Center listening on http://%s  (loopback-only + CSRF protected, Ctrl+C to stop)\n", addr)
	fmt.Printf("  · Unified Portal : http://%s/\n", addr)
	fmt.Printf("  · Fleet Hub API  : --push-hub http://%s  (Fleet Hub tab: http://%s/#hub)\n", addr, addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		if unified != nil {
			unified.ShutdownGateway()
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func readProxyEvents(logPath string, maxEvents int) []proxy.AuditEvent {
	if logPath == "" {
		return []proxy.AuditEvent{}
	}
	f, err := os.Open(logPath)
	if err != nil {
		return []proxy.AuditEvent{}
	}
	defer f.Close()

	var all []proxy.AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev proxy.AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err == nil {
			all = append(all, ev)
		}
	}
	if maxEvents > 0 && len(all) > maxEvents {
		all = all[len(all)-maxEvents:]
	}
	return all
}

func isLoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func generateToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(v)
}
