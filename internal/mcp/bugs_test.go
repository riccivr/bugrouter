package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/riccivr/bugrouter/internal/adapter"
	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/httpx"
	"github.com/riccivr/bugrouter/internal/introspector"
	"github.com/riccivr/bugrouter/internal/resolver"
)

func TestMCPBugDBPrecheckAndGraph(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search/issues":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"items":[{"number":42,"title":"Parser segfault on malformed header","html_url":"https://github.com/acme/parser/issues/42","state":"open"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	draftStore := adapter.NewDraftStore(filepath.Join(dir, "drafts"))
	bugStore := adapter.NewBugStore(filepath.Join(dir, "bugs.json"))
	wf := resolver.NewWaterfall(time.Second, resolver.NewDirectProbe())
	client := httpx.NewTestClient(time.Second)
	intro := introspector.New(client).WithEndpoints(introspector.Endpoints{GitHubAPIBaseURL: ts.URL})
	finder := dedup.NewFinder(client).WithEndpoints(dedup.Endpoints{GitHubAPIBaseURL: ts.URL})

	srv := NewServer(wf, draftStore).WithBugStore(bugStore).WithIntrospector(intro).WithFinder(finder)

	var in, out bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"draft_bug_report","arguments":{"query":"https://github.com/acme/parser","title":"Parser segfault on malformed header"}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tracked_bugs","arguments":{}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_bug_graph","arguments":{"format":"mermaid"}}}` + "\n")

	if err := srv.Run(context.Background(), &in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(lines), out.String())
	}

	var r1 jsonrpcResponse
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil {
		t.Fatalf("unmarshal r1: %v", err)
	}
	text1 := r1.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text1, `"blocked": true`) || !strings.Contains(text1, `"blocked_existing"`) {
		t.Errorf("expected draft_bug_report to be blocked, got:\n%s", text1)
	}

	drafts, err := draftStore.List()
	if err != nil || len(drafts) != 0 {
		t.Fatalf("expected 0 staged drafts, got %d (err=%v)", len(drafts), err)
	}

	var r2 jsonrpcResponse
	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil {
		t.Fatalf("unmarshal r2: %v", err)
	}
	text2 := r2.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text2, "Parser segfault on malformed header") {
		t.Errorf("expected tracked bug in list_tracked_bugs, got:\n%s", text2)
	}

	var r3 jsonrpcResponse
	if err := json.Unmarshal([]byte(lines[2]), &r3); err != nil {
		t.Fatalf("unmarshal r3: %v", err)
	}
	text3 := r3.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text3, "flowchart LR") {
		t.Errorf("expected mermaid output, got:\n%s", text3)
	}
}
