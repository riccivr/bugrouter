package adapter

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/httpx"
	"github.com/riccivr/bugrouter/internal/resolver"
)

func TestBugStoreCRUDAndDedup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bugs.json")
	store := NewBugStore(path)

	bug1, created, err := store.Add(AddBugInput{
		Package:     "yt-dlp",
		Ecosystem:   "python",
		Title:       "HLS download fails with AKIAIOSFODNN7EXAMPLE",
		Summary:     "Token in /home/alice/log",
		Origin:      OriginUpstream,
		Status:      "open",
		UpstreamURL: "https://github.com/yt-dlp/yt-dlp/issues/1234/#issuecomment-1",
		ExternalID:  "1234",
		Tags:        []string{"HLS", "video"},
	})
	if err != nil {
		t.Fatalf("Add bug1: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true")
	}
	if strings.Contains(string(bug1.Title), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("title leaked secret: %s", bug1.Title)
	}
	if bug1.UpstreamURL != "https://github.com/yt-dlp/yt-dlp/issues/1234" {
		t.Errorf("unexpected normalized URL: %s", bug1.UpstreamURL)
	}

	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("stat bugs.json: %v", statErr)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("bugs.json perm = %o, want 0600", perm)
		}
	}

	merged, created2, err := store.Add(AddBugInput{
		Package:     "yt-dlp",
		Title:       "HLS download fails",
		Origin:      OriginUpstream,
		Status:      "open",
		UpstreamURL: "https://github.com/yt-dlp/yt-dlp/issues/1234",
		Tags:        []string{"regression", "hls"},
	})
	if err != nil {
		t.Fatalf("Add duplicate URL: %v", err)
	}
	if created2 {
		t.Fatalf("expected created=false when URL already tracked")
	}
	if merged.ID != bug1.ID {
		t.Errorf("merged ID = %s, want %s", merged.ID, bug1.ID)
	}
	if len(merged.Tags) != 3 {
		t.Errorf("expected 3 merged tags, got %v", merged.Tags)
	}

	got, err := store.Get(bug1.ID[:6])
	if err != nil {
		t.Fatalf("Get by prefix: %v", err)
	}
	if got.ID != bug1.ID {
		t.Errorf("Get returned %s, want %s", got.ID, bug1.ID)
	}

	list, err := store.List(BugFilter{Package: "yt-dlp", Tag: "regression"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 filtered bug, got %d", len(list))
	}

	if _, err := store.UpdateStatus(bug1.ID, "closed"); err != nil {
		t.Fatalf("UpdateStatus: %v", err)
	}
	updated, err := store.Get(bug1.ID)
	if err != nil || updated.Status != "closed" {
		t.Fatalf("expected closed status, got %+v (err=%v)", updated, err)
	}

	if err := store.Remove(bug1.ID); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	after, err := store.List(BugFilter{})
	if err != nil || len(after) != 0 {
		t.Fatalf("expected empty list after remove, got %d (err=%v)", len(after), err)
	}
}

func TestBugStoreGraphAndCycleDetection(t *testing.T) {
	store := NewBugStore(filepath.Join(t.TempDir(), "bugs.json"))

	up, _, err := store.Add(AddBugInput{
		Package:     "openssl",
		Title:       "TLS handshake timeout",
		Origin:      OriginUpstream,
		Status:      "open",
		UpstreamURL: "https://github.com/openssl/openssl/issues/99",
	})
	if err != nil {
		t.Fatalf("add up: %v", err)
	}
	patch, _, err := store.Add(AddBugInput{
		Package: "curl",
		Title:   "company patch: bump timeout",
		Origin:  OriginCompanyPatch,
		Status:  "patched",
	})
	if err != nil {
		t.Fatalf("add patch: %v", err)
	}
	app, _, err := store.Add(AddBugInput{
		Package: "billing-svc",
		Title:   "checkout webhook timeout",
		Origin:  OriginInternal,
		Status:  "open",
	})
	if err != nil {
		t.Fatalf("add app: %v", err)
	}

	if err := store.Link(up.ID, patch.ID, RelPatchedBy, "temp fork"); err != nil {
		t.Fatalf("link up->patch: %v", err)
	}
	if err := store.Link(app.ID, up.ID, RelCausedBy, "root cause"); err != nil {
		t.Fatalf("link app->up: %v", err)
	}
	if err := store.Link(up.ID, up.ID, RelRelatesTo, "self"); err == nil {
		t.Fatalf("expected self-link error")
	}

	g, err := store.Graph(app.ID)
	if err != nil {
		t.Fatalf("Graph: %v", err)
	}
	if len(g.Nodes) != 3 || len(g.Edges) != 2 {
		t.Fatalf("expected 3 nodes / 2 edges, got %d / %d", len(g.Nodes), len(g.Edges))
	}
	if g.HasCycle {
		t.Errorf("expected no cycle")
	}
	txt := FormatGraphText(g)
	if !strings.Contains(txt, "patched_by") || !strings.Contains(txt, "caused_by") {
		t.Errorf("unexpected text graph:\n%s", txt)
	}
	mmd := FormatGraphMermaid(g)
	if !strings.Contains(mmd, "flowchart LR") || !strings.Contains(mmd, "|patched_by|") {
		t.Errorf("unexpected mermaid graph:\n%s", mmd)
	}

	if err := store.Link(patch.ID, app.ID, RelBlocks, "cycle edge"); err != nil {
		t.Fatalf("link cycle: %v", err)
	}
	cg, err := store.Graph("")
	if err != nil {
		t.Fatalf("Graph cycle: %v", err)
	}
	if !cg.HasCycle {
		t.Errorf("expected HasCycle=true")
	}

	if err := store.Remove(patch.ID); err != nil {
		t.Fatalf("remove patch: %v", err)
	}
	after, err := store.Get(up.ID)
	if err != nil {
		t.Fatalf("get up: %v", err)
	}
	if len(after.Edges) != 0 {
		t.Errorf("expected dangling edge to be stripped, got %+v", after.Edges)
	}
}

func TestBugStorePrecheckAndPatchLink(t *testing.T) {
	dir := t.TempDir()
	bugStore := NewBugStore(filepath.Join(dir, "bugs.json"))
	patchStore := NewPatchStore(filepath.Join(dir, "patches.json"))

	upstreamURL := "https://github.com/acme/lib/issues/42"
	if _, err := patchStore.Record("acme/lib", "go", "../forks/lib", "go.mod", upstreamURL, "avoid nil panic"); err != nil {
		t.Fatalf("record patch: %v", err)
	}

	target := resolver.Target{
		CanonicalName: "acme/lib",
		Layer:         resolver.LayerWorkspace,
	}
	dups := []dedup.ExistingIssue{
		{
			ID:    "42",
			Title: "Nil pointer panic parsing config",
			URL:   upstreamURL,
			State: "open",
			Score: 0.75,
		},
	}

	res, err := bugStore.PrecheckAndTrack(target, "Nil pointer panic parsing config", "details", "go", dups, patchStore, PrecheckOptions{})
	if err != nil {
		t.Fatalf("PrecheckAndTrack: %v", err)
	}
	if !res.Exists || res.Action != "blocked_existing" {
		t.Fatalf("expected blocked_existing, got %+v", res)
	}
	if len(res.Recorded) != 2 {
		t.Fatalf("expected 2 newly recorded nodes (upstream + company_patch), got %d: %+v", len(res.Recorded), res.Recorded)
	}

	// Second call offline (no upstream dups) should still block from local DB.
	res2, err := bugStore.PrecheckAndTrack(target, "Nil pointer panic parsing config", "details", "go", nil, patchStore, PrecheckOptions{})
	if err != nil {
		t.Fatalf("PrecheckAndTrack offline: %v", err)
	}
	if !res2.Exists || res2.Action != "blocked_existing" {
		t.Fatalf("expected offline local_db block, got %+v", res2)
	}
	if len(res2.Matches) == 0 || res2.Matches[0].Source != "local_db" {
		t.Fatalf("expected local_db match, got %+v", res2.Matches)
	}

	// Low score should record without blocking.
	res3, err := bugStore.PrecheckAndTrack(target, "Different timeout symptom", "details", "go", []dedup.ExistingIssue{
		{
			ID:    "88",
			Title: "Timeout symptom during retry",
			URL:   "https://github.com/acme/lib/issues/88",
			State: "open",
			Score: 0.40,
		},
	}, nil, PrecheckOptions{})
	if err != nil {
		t.Fatalf("PrecheckAndTrack low score: %v", err)
	}
	if res3.Action != "tracked_existing" {
		t.Fatalf("expected tracked_existing, got %+v", res3)
	}
}

func TestBugStoreCheckUpstreamStatuses(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/lib/issues/7" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"state":"closed"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	store := NewBugStore(filepath.Join(t.TempDir(), "bugs.json"))
	up, _, err := store.Add(AddBugInput{
		Package:     "acme/lib",
		Title:       "memory leak",
		Origin:      OriginUpstream,
		Status:      "open",
		UpstreamURL: ts.URL + "/acme/lib/issues/7",
		ExternalID:  "7",
	})
	if err != nil {
		t.Fatalf("add up: %v", err)
	}
	dep, _, err := store.Add(AddBugInput{
		Package: "my-app",
		Title:   "OOM in worker",
		Origin:  OriginInternal,
		Status:  "open",
	})
	if err != nil {
		t.Fatalf("add dep: %v", err)
	}
	if err := store.Link(dep.ID, up.ID, RelDependsOn, "blocked by leak"); err != nil {
		t.Fatalf("link: %v", err)
	}

	results, err := store.CheckUpstreamStatuses(context.Background(), httpx.NewTestClient(5*time.Second), "", "")
	if err != nil {
		t.Fatalf("CheckUpstreamStatuses: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].UpstreamState != "closed" || !results[0].Changed {
		t.Fatalf("expected closed/changed, got %+v", results[0])
	}
	if len(results[0].UnblockedIDs) != 1 || results[0].UnblockedIDs[0] != dep.ID {
		t.Fatalf("expected unblocked [%s], got %v", dep.ID, results[0].UnblockedIDs)
	}
}
