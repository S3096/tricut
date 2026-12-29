package authsurface

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAuth002_GoGinRouteMiddlewareAsymmetry_PositiveAndNegative(t *testing.T) {
	vulnGin := model.Asset{
		ID:      "agentcode:routes.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/routes.go",
		Content: `package server
import "github.com/gin-gonic/gin"

func RegisterRoutes(r *gin.Engine) {
	r.GET("/health", healthHandler)
	r.POST("/api/projects", authMiddleware, createProject)
	r.DELETE("/api/projects/:id", authMiddleware, deleteProject)
	r.POST("/api/agent-chat", handleAgentChat)
}

func healthHandler(c *gin.Context) { c.String(200, "ok") }
func createProject(c *gin.Context) { c.JSON(200, nil) }
func deleteProject(c *gin.Context) { c.JSON(200, nil) }
func handleAgentChat(c *gin.Context) { c.JSON(200, map[string]string{"ok": "1"}) }
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}

	got := AnalyzeAssets([]model.Asset{vulnGin})
	found := false
	for _, f := range got {
		if f.RuleID == "TRICUT-AUTH-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected TRICUT-AUTH-002 for unauthenticated Gin POST /api/agent-chat, got %+v", got)
	}

	// Safe: group-level .Use(authMiddleware) protects all sibling routes
	safeGin := model.Asset{
		ID:      "agentcode:routes.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/routes.go",
		Content: `package server
import "github.com/gin-gonic/gin"

func RegisterRoutes(r *gin.Engine) {
	r.GET("/health", healthHandler)
	api := r.Group("/api")
	api.Use(authMiddleware)
	api.POST("/projects", createProject)
	api.DELETE("/projects/:id", deleteProject)
	api.POST("/agent-chat", handleAgentChat)
}

func healthHandler(c *gin.Context) { c.String(200, "ok") }
func createProject(c *gin.Context) { c.JSON(200, nil) }
func deleteProject(c *gin.Context) { c.JSON(200, nil) }
func handleAgentChat(c *gin.Context) { c.JSON(200, map[string]string{"ok": "1"}) }
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if gotSafe := AnalyzeAssets([]model.Asset{safeGin}); len(gotSafe) != 0 {
		t.Fatalf("expected 0 findings when router group uses authMiddleware, got %+v", gotSafe)
	}
}

func TestAuth002_GoSiblingHandlerInlineAuthzHelperAsymmetry(t *testing.T) {
	vulnHandlers := model.Asset{
		ID:      "agentcode:handlers.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/api/handlers.go",
		Content: `package api
import "net/http"

func HandleUpdateProject(w http.ResponseWriter, r *http.Request) {
	if !requireProjectWriter(w, r) { return }
	w.WriteHeader(200)
}

func HandleDeleteProject(w http.ResponseWriter, r *http.Request) {
	if !requireProjectWriter(w, r) { return }
	w.WriteHeader(200)
}

func HandleRunAgent(w http.ResponseWriter, r *http.Request) {
	if !requireProjectWriter(w, r) { return }
	w.WriteHeader(200)
}

func HandleAgentChat(w http.ResponseWriter, r *http.Request) {
	projectID := r.URL.Query().Get("project_id")
	_ = projectID
	w.WriteHeader(200)
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	got := AnalyzeAssets([]model.Asset{vulnHandlers})
	found := false
	for _, f := range got {
		if f.RuleID == "TRICUT-AUTH-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected TRICUT-AUTH-002 when 3 sibling handlers call requireProjectWriter and HandleAgentChat omits it, got %+v", got)
	}

	// Safe: all mutating handlers call requireProjectWriter and only /health omits it
	safeHandlers := model.Asset{
		ID:      "agentcode:handlers.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/api/handlers.go",
		Content: `package api
import "net/http"

func HandleHealth(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }
func HandleUpdateProject(w http.ResponseWriter, r *http.Request) {
	if !requireProjectWriter(w, r) { return }
}
func HandleDeleteProject(w http.ResponseWriter, r *http.Request) {
	if !requireProjectWriter(w, r) { return }
}
func HandleRunAgent(w http.ResponseWriter, r *http.Request) {
	if !requireProjectWriter(w, r) { return }
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if gotSafe := AnalyzeAssets([]model.Asset{safeHandlers}); len(gotSafe) != 0 {
		t.Fatalf("expected 0 findings when only HandleHealth omits requireProjectWriter, got %+v", gotSafe)
	}
}

func TestAuth002_AuditEdgeCases_ChiShadowing_KeyAuth_InlineSessionID(t *testing.T) {
	// P0 #3: Inline FuncLit with local var `sessionID` must NOT count as auth middleware!
	vulnInline := model.Asset{
		ID:      "agentcode:inline.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/inline.go",
		Content: `package server
import "github.com/gin-gonic/gin"
func Mount(r *gin.Engine) {
	r.POST("/api/a", authMiddleware, hA)
	r.POST("/api/b", authMiddleware, hB)
	r.POST("/api/chat", func(c *gin.Context) {
		sessionID := c.Query("session_id")
		c.JSON(200, sessionID)
	})
}
func hA(c *gin.Context) {}
func hB(c *gin.Context) {}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if got := AnalyzeAssets([]model.Asset{vulnInline}); len(got) == 0 {
		t.Fatalf("expected TRICUT-AUTH-002 even when inline handler has local variable sessionID")
	}

	// P0 #4 + P1 #14: Echo middleware.KeyAuth group + versioned /api/v1/login must produce 0 findings!
	safeEcho := model.Asset{
		ID:      "agentcode:echo.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/echo.go",
		Content: `package server
import "github.com/labstack/echo/v4"
func Mount(e *echo.Echo) {
	e.POST("/api/v1/login", loginHandler)
	api := e.Group("/api", middleware.KeyAuth(checkKey))
	api.POST("/admin/a", requireAdmin, hA)
	api.POST("/admin/b", requireAdmin, hB)
	api.POST("/projects", createProject)
}
func loginHandler(c echo.Context) error { return nil }
func hA(c echo.Context) error { return nil }
func hB(c echo.Context) error { return nil }
func createProject(c echo.Context) error { return nil }
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if got := AnalyzeAssets([]model.Asset{safeEcho}); len(got) != 0 {
		t.Fatalf("expected 0 findings on Echo KeyAuth group + /api/v1/login, got %+v", got)
	}

	// P0 #5: Chi closure shadowing `r.Group(func(r chi.Router) { r.Use(authMW) })` must NOT silence outer unguarded r.Post!
	vulnChi := model.Asset{
		ID:      "agentcode:chi.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/chi.go",
		Content: `package server
import (
	"net/http"
	"github.com/go-chi/chi/v5"
)
func Mount(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(authMiddleware)
		r.Post("/api/internal", hInternal)
	})
	r.With(authMiddleware).Post("/api/a", hA)
	r.With(authMiddleware).Delete("/api/b", hB)
	r.Post("/api/unprotected", hOpen)
}
func hInternal(w http.ResponseWriter, r *http.Request) {}
func hA(w http.ResponseWriter, r *http.Request) {}
func hB(w http.ResponseWriter, r *http.Request) {}
func hOpen(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if got := AnalyzeAssets([]model.Asset{vulnChi}); len(got) == 0 {
		t.Fatalf("expected TRICUT-AUTH-002 on outer Chi router despite shadowed inner r.Use(authMiddleware)")
	}

	// Echo named handler with trailing auth middleware + NoAuth/OptionalAuth must NOT count as auth!
	echoAsset := model.Asset{
		ID:      "agentcode:echo_routes.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/echo_routes.go",
		Content: `package server
import "github.com/labstack/echo/v4"
type H struct{}
func (h *H) Create(c echo.Context) error { return nil }
func (h *H) Delete(c echo.Context) error { return nil }
func (h *H) Update(c echo.Context) error { return nil }
func MountEcho(e *echo.Echo, h *H, requireAuth, OptionalAuth echo.MiddlewareFunc) {
	e.POST("/api/a", h.Create, requireAuth)
	e.DELETE("/api/b", h.Delete, requireAuth)
	e.POST("/api/c", h.Update, OptionalAuth)
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	gotEcho := AnalyzeAssets([]model.Asset{echoAsset})
	if len(gotEcho) != 1 || gotEcho[0].RuleID != "TRICUT-AUTH-002" {
		t.Fatalf("expected TRICUT-AUTH-002 on Echo route guarded only by OptionalAuth, got: %+v", gotEcho)
	}
}
