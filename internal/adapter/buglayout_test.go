package adapter

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLayoutGraphSVGAndTree(t *testing.T) {
	store := NewBugStore(filepath.Join(t.TempDir(), "bugs.json"))

	app, _, err := store.Add(AddBugInput{Package: "billing-svc", Title: "checkout timeout", Origin: OriginInternal, Status: "open"})
	if err != nil {
		t.Fatalf("add app: %v", err)
	}
	up, _, err := store.Add(AddBugInput{Package: "openssl", Title: "TLS stall <on> & retry", Origin: OriginUpstream, Status: "open", UpstreamURL: "https://github.com/openssl/openssl/issues/9"})
	if err != nil {
		t.Fatalf("add up: %v", err)
	}
	patch, _, err := store.Add(AddBugInput{Package: "curl", Title: "bump TLS timeout", Origin: OriginCompanyPatch, Status: "patched"})
	if err != nil {
		t.Fatalf("add patch: %v", err)
	}
	if err := store.Link(app.ID, up.ID, RelCausedBy, "root cause"); err != nil {
		t.Fatalf("link app->up: %v", err)
	}
	if err := store.Link(up.ID, patch.ID, RelPatchedBy, "temp fork"); err != nil {
		t.Fatalf("link up->patch: %v", err)
	}

	g, err := store.Graph("")
	if err != nil {
		t.Fatalf("Graph: %v", err)
	}
	layout := LayoutGraph(g)
	if len(layout.Nodes) != 3 || len(layout.Edges) != 2 {
		t.Fatalf("expected 3 nodes / 2 edges, got %d / %d", len(layout.Nodes), len(layout.Edges))
	}
	if layout.Width <= 0 || layout.Height <= 0 {
		t.Fatalf("expected positive SVG dimensions, got %dx%d", layout.Width, layout.Height)
	}
	posByID := make(map[string]LayoutNode)
	for _, n := range layout.Nodes {
		posByID[n.ID] = n
	}
	if !(posByID[app.ID].Layer < posByID[up.ID].Layer && posByID[up.ID].Layer < posByID[patch.ID].Layer) {
		t.Errorf("expected left-to-right layering app < up < patch, got %d, %d, %d",
			posByID[app.ID].Layer, posByID[up.ID].Layer, posByID[patch.ID].Layer)
	}

	svg := FormatGraphSVG(layout)
	if !strings.Contains(svg, "<svg") || !strings.Contains(svg, "&lt;on&gt; &amp; retry") {
		t.Errorf("expected escaped SVG output, got:\n%s", svg)
	}

	tree := FormatGraphTree(g, TreeOptions{Color: false, ASCII: false})
	if !strings.Contains(tree, "billing-svc") || !strings.Contains(tree, "caused_by") || !strings.Contains(tree, "patched_by") || !strings.Contains(tree, "└──") {
		t.Errorf("unexpected unicode tree:\n%s", tree)
	}
	ascii := FormatGraphTree(g, TreeOptions{Color: false, ASCII: true})
	if !strings.Contains(ascii, "`--") || !strings.Contains(ascii, "-->") {
		t.Errorf("unexpected ascii tree:\n%s", ascii)
	}

	// Introducing a cycle should flag HasCycle and emit a cycle marker without looping.
	if err := store.Link(patch.ID, app.ID, RelBlocks, "cycle"); err != nil {
		t.Fatalf("link cycle: %v", err)
	}
	cg, err := store.Graph(app.ID)
	if err != nil {
		t.Fatalf("Graph cycle: %v", err)
	}
	cl := LayoutGraph(cg)
	if !cl.HasCycle {
		t.Errorf("expected HasCycle=true")
	}
	hasBack := false
	for _, e := range cl.Edges {
		if e.IsBackEdge {
			hasBack = true
		}
	}
	if !hasBack {
		t.Errorf("expected at least one back-edge")
	}
	cycleTree := FormatGraphTree(cg, TreeOptions{Color: false, ASCII: false})
	if !strings.Contains(cycleTree, "↺ cycle") {
		t.Errorf("expected cycle marker in tree:\n%s", cycleTree)
	}
}
