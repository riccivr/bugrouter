package cloud

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/riccivr/bugrouter/internal/adapter"
)

func TestCloudBugsAPIAndDraftPrecheckGate(t *testing.T) {
	dir := t.TempDir()
	draftStore := adapter.NewDraftStore(filepath.Join(dir, "drafts"))
	bugStore := adapter.NewBugStore(filepath.Join(dir, "bugs.json"))
	patchStore := adapter.NewPatchStore(filepath.Join(dir, "patches.json"))

	srv := NewServer(":0", draftStore, nil).WithBugStore(bugStore).WithPatchStore(patchStore).WithIntrospector(nil)
	h := srv.Handler()

	// Record a known bug for https://github.com/acme/lib
	createBody := `{"package":"https://github.com/acme/lib","title":"JSON decoder panic on empty input","origin":"upstream","status":"open","upstream_url":"https://github.com/acme/lib/issues/12"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/bugs", strings.NewReader(createBody))
	req.Header.Set("X-Bugrouter-Request", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/bugs = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Created bool               `json:"created"`
		Bug     adapter.TrackedBug `json:"bug"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created bug: %v", err)
	}

	// Attempt to create a duplicate draft without allow_duplicate -> 409 Conflict
	draftPayload := `{"query":"https://github.com/acme/lib","title":"JSON decoder panic on empty input","summary":"repro"}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/drafts", strings.NewReader(draftPayload))
	req2.Header.Set("X-Bugrouter-Request", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate draft, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if !bytes.Contains(rec2.Body.Bytes(), []byte("blocked_existing")) {
		t.Errorf("expected blocked_existing in response: %s", rec2.Body.String())
	}

	// Add an internal bug and link it, then fetch graph
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/bugs", strings.NewReader(`{"package":"web-api","title":"500 on webhook","origin":"internal"}`))
	req3.Header.Set("X-Bugrouter-Request", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusCreated {
		t.Fatalf("POST internal bug = %d: %s", rec3.Code, rec3.Body.String())
	}
	var internalBug struct {
		Bug adapter.TrackedBug `json:"bug"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &internalBug); err != nil {
		t.Fatalf("unmarshal internal bug: %v", err)
	}

	linkPayload := `{"target_id":"` + created.Bug.ID + `","relation":"caused_by","note":"empty webhook body"}`
	req4 := httptest.NewRequest(http.MethodPost, "/api/v1/bugs/"+internalBug.Bug.ID+"/links", strings.NewReader(linkPayload))
	req4.Header.Set("X-Bugrouter-Request", "1")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("POST link = %d: %s", rec4.Code, rec4.Body.String())
	}

	req5 := httptest.NewRequest(http.MethodGet, "/api/v1/bugs/graph?root="+internalBug.Bug.ID, nil)
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("GET graph = %d: %s", rec5.Code, rec5.Body.String())
	}
	var g adapter.BugGraph
	if err := json.Unmarshal(rec5.Body.Bytes(), &g); err != nil {
		t.Fatalf("unmarshal graph: %v", err)
	}
	if len(g.Nodes) != 2 || len(g.Edges) != 1 {
		t.Fatalf("expected 2 nodes / 1 edge, got %d / %d", len(g.Nodes), len(g.Edges))
	}
}

func TestBugGraphLayoutSVGAndPublicAssets(t *testing.T) {
	dir := t.TempDir()
	bugStore := adapter.NewBugStore(filepath.Join(dir, "bugs.json"))
	srv := NewServer(":0", adapter.NewDraftStore(filepath.Join(dir, "drafts")), nil).
		WithBugStore(bugStore).
		WithAuthToken("secret-token")
	h := srv.Handler()

	if _, _, err := bugStore.Add(adapter.AddBugInput{Package: "openssl", Title: "timeout", Origin: adapter.OriginUpstream, Status: "open"}); err != nil {
		t.Fatalf("add bug: %v", err)
	}

	// Static UI assets stay public so login screen and Bug Graph load when auth is enabled.
	for _, asset := range []string{"/assets/styles.css", "/assets/app.js", "/assets/graph.js"} {
		req := httptest.NewRequest(http.MethodGet, asset, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", asset, rec.Code)
		}
	}

	reqLayout := httptest.NewRequest(http.MethodGet, "/api/v1/bugs/graph?format=layout", nil)
	reqLayout.Header.Set("Authorization", "Bearer secret-token")
	recLayout := httptest.NewRecorder()
	h.ServeHTTP(recLayout, reqLayout)
	if recLayout.Code != http.StatusOK {
		t.Fatalf("GET layout = %d: %s", recLayout.Code, recLayout.Body.String())
	}
	var layout adapter.BugLayout
	if err := json.Unmarshal(recLayout.Body.Bytes(), &layout); err != nil {
		t.Fatalf("unmarshal layout: %v", err)
	}
	if len(layout.Nodes) != 1 || layout.Width <= 0 {
		t.Fatalf("unexpected layout: %+v", layout)
	}

	reqSVG := httptest.NewRequest(http.MethodGet, "/api/v1/bugs/graph?format=svg", nil)
	reqSVG.Header.Set("Authorization", "Bearer secret-token")
	recSVG := httptest.NewRecorder()
	h.ServeHTTP(recSVG, reqSVG)
	if recSVG.Code != http.StatusOK || !strings.Contains(recSVG.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("GET svg = %d (%s)", recSVG.Code, recSVG.Header().Get("Content-Type"))
	}
	if !strings.Contains(recSVG.Body.String(), "<svg") {
		t.Errorf("expected <svg> output")
	}
}
