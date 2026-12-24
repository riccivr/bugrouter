package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/riccivr/bugrouter/internal/adapter"
	"github.com/riccivr/bugrouter/internal/httpx"
)

func TestBugCLIGraphAndSyncPatches(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", tempDir)

	patchStore := adapter.NewPatchStore("")
	if _, err := patchStore.Record("acme/core", "go", "../forks/core", "go.mod", "https://github.com/acme/core/issues/55", "fix nil deref"); err != nil {
		t.Fatalf("record patch: %v", err)
	}

	var out, errOut bytes.Buffer
	if code := runBug(context.Background(), nil, &out, &errOut, []string{"sync-patches"}); code != 0 {
		t.Fatalf("bug sync-patches failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "2 new node(s)") || !strings.Contains(out.String(), "1 edge(s) linked") {
		t.Errorf("unexpected sync output: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBug(context.Background(), nil, &out, &errOut, []string{"add", "--pkg", "billing-app", "--title", "checkout crash", "--origin", "internal", "--json"}); code != 0 {
		t.Fatalf("bug add failed (%d): %s", code, errOut.String())
	}
	var addResp struct {
		Created bool               `json:"created"`
		Bug     adapter.TrackedBug `json:"bug"`
	}
	if err := json.Unmarshal(out.Bytes(), &addResp); err != nil {
		t.Fatalf("unmarshal add json: %v", err)
	}
	if !addResp.Created {
		t.Fatalf("expected created=true")
	}

	bugStore := adapter.NewBugStore("")
	upBugs, err := bugStore.List(adapter.BugFilter{Origin: adapter.OriginUpstream})
	if err != nil || len(upBugs) != 1 {
		t.Fatalf("expected 1 upstream bug, got %d (err=%v)", len(upBugs), err)
	}

	out.Reset()
	errOut.Reset()
	if code := runBug(context.Background(), nil, &out, &errOut, []string{"link", addResp.Bug.ID, "caused_by", upBugs[0].ID, "--note", "nil deref"}); code != 0 {
		t.Fatalf("bug link failed (%d): %s", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := runBug(context.Background(), nil, &out, &errOut, []string{"graph", "--format", "mermaid", addResp.Bug.ID}); code != 0 {
		t.Fatalf("bug graph mermaid failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "flowchart LR") || !strings.Contains(out.String(), "|caused_by|") || !strings.Contains(out.String(), "|patched_by|") {
		t.Errorf("unexpected mermaid graph:\n%s", out.String())
	}
}

func TestDraftPrecheckBlocksExistingBugAndRecordsIt(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v3/search/issues"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"total_count":1,"items":[{"number":77,"title":"Crash on startup timeout","html_url":"http://%s/org/app/issues/77","state":"open"}]}`, r.Host)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	tempDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tempDir, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tempDir, "cache"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tempDir, "config"))

	servicesPath := filepath.Join(tempDir, "services.json")
	servicesJSON := fmt.Sprintf(`{"services":[{"name":"sample-svc","repository_url":"%s/org/app","tracker":{"protocol":"github","url":"%s/org/app/issues"}}]}`, ts.URL, ts.URL)
	if err := os.WriteFile(servicesPath, []byte(servicesJSON), 0600); err != nil {
		t.Fatalf("write services.json: %v", err)
	}
	t.Setenv("BUGROUTER_SERVICES_FILE", servicesPath)

	client := httpx.NewTestClient(5 * time.Second)
	var out, errOut bytes.Buffer

	code := runDraft(context.Background(), client, strings.NewReader(""), &out, &errOut, []string{
		"--title", "Crash on startup timeout",
		"--summary", "Fails on boot",
		"--no-cache",
		"sample-svc",
	})
	if code != 2 {
		t.Fatalf("expected exit code 2 (blocked_existing), got %d\nout: %s\nerr: %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Recorded into Bug DB") {
		t.Errorf("expected recorded summary, got:\n%s", out.String())
	}

	drafts, err := adapter.NewDraftStore("").List()
	if err != nil {
		t.Fatalf("list drafts: %v", err)
	}
	if len(drafts) != 0 {
		t.Fatalf("expected 0 staged drafts when blocked, got %d", len(drafts))
	}

	tracked, err := adapter.NewBugStore("").List(adapter.BugFilter{})
	if err != nil || len(tracked) != 1 {
		t.Fatalf("expected 1 tracked bug recorded in bugs.json, got %d (err=%v)", len(tracked), err)
	}

	out.Reset()
	errOut.Reset()
	codeOverride := runDraft(context.Background(), client, strings.NewReader(""), &out, &errOut, []string{
		"--title", "Crash on startup timeout",
		"--summary", "Fails on boot",
		"--allow-duplicate",
		"--no-cache",
		"sample-svc",
	})
	if codeOverride != 0 {
		t.Fatalf("expected exit code 0 with --allow-duplicate, got %d\nout: %s\nerr: %s", codeOverride, out.String(), errOut.String())
	}
}
