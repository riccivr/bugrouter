package adapter

import (
	"fmt"
	"html"
	"math"
	"sort"
	"strings"
)

const (
	layoutCardWidth  = 244
	layoutCardHeight = 78
	layoutColGap     = 96
	layoutRowGap     = 28
	layoutPadding    = 40
)

// LayoutPoint is a 2D coordinate in SVG pixel space.
type LayoutPoint struct {
	X int `json:"x"`
	Y int `json:"y"`
}

// LayoutNode holds a TrackedBug together with deterministic graph coordinates.
type LayoutNode struct {
	ID     string     `json:"id"`
	Bug    TrackedBug `json:"bug"`
	Layer  int        `json:"layer"`
	X      int        `json:"x"`
	Y      int        `json:"y"`
	Width  int        `json:"width"`
	Height int        `json:"height"`
}

// LayoutEdge represents a routed directed edge between two positioned nodes.
type LayoutEdge struct {
	FromID     string        `json:"from_id"`
	ToID       string        `json:"to_id"`
	Relation   BugRelation   `json:"relation"`
	Note       string        `json:"note,omitempty"`
	IsBackEdge bool          `json:"is_back_edge,omitempty"`
	Points     []LayoutPoint `json:"points"` // 4 points: start, ctrl1, ctrl2, end
}

// BugLayout is a renderer-agnostic layered DAG projection shared by SVG and the browser UI.
type BugLayout struct {
	RootID   string       `json:"root_id,omitempty"`
	Width    int          `json:"width"`
	Height   int          `json:"height"`
	Nodes    []LayoutNode `json:"nodes"`
	Edges    []LayoutEdge `json:"edges"`
	HasCycle bool         `json:"has_cycle"`
}

// TreeOptions controls terminal tree formatting.
type TreeOptions struct {
	Color bool
	ASCII bool
}

// LayoutGraph computes deterministic left-to-right layered coordinates for g.
func LayoutGraph(g *BugGraph) *BugLayout {
	if g == nil || len(g.Nodes) == 0 {
		return &BugLayout{
			Nodes: []LayoutNode{},
			Edges: []LayoutEdge{},
		}
	}

	byID := make(map[string]TrackedBug, len(g.Nodes))
	adj := make(map[string][]string, len(g.Nodes))
	inDeg := make(map[string]int, len(g.Nodes))
	ids := make([]string, 0, len(g.Nodes))

	for _, n := range g.Nodes {
		byID[n.Bug.ID] = n.Bug
		ids = append(ids, n.Bug.ID)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := byID[ids[i]], byID[ids[j]]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ID < b.ID
	})

	sortedEdges := make([]BugGraphEdge, len(g.Edges))
	copy(sortedEdges, g.Edges)
	sort.Slice(sortedEdges, func(i, j int) bool {
		if sortedEdges[i].FromID != sortedEdges[j].FromID {
			return sortedEdges[i].FromID < sortedEdges[j].FromID
		}
		if sortedEdges[i].ToID != sortedEdges[j].ToID {
			return sortedEdges[i].ToID < sortedEdges[j].ToID
		}
		return sortedEdges[i].Relation < sortedEdges[j].Relation
	})

	for _, e := range sortedEdges {
		if _, ok := byID[e.FromID]; !ok {
			continue
		}
		if _, ok := byID[e.ToID]; !ok {
			continue
		}
		adj[e.FromID] = append(adj[e.FromID], e.ToID)
		inDeg[e.ToID]++
	}

	// Deterministic DFS classifies back-edges so layering runs on a strict DAG.
	color := make(map[string]int, len(ids))
	backEdge := make(map[string]bool)
	hasCycle := false
	var dfs func(u string)
	dfs = func(u string) {
		color[u] = 1
		for _, v := range adj[u] {
			if color[v] == 1 {
				backEdge[u+"->"+v] = true
				hasCycle = true
				continue
			}
			if color[v] == 0 {
				dfs(v)
			}
		}
		color[u] = 2
	}

	// Start traversal from root or zero-in-degree nodes for natural reading order.
	if g.RootID != "" {
		if _, ok := byID[g.RootID]; ok {
			dfs(g.RootID)
		}
	}
	for _, id := range ids {
		if inDeg[id] == 0 && color[id] == 0 {
			dfs(id)
		}
	}
	for _, id := range ids {
		if color[id] == 0 {
			dfs(id)
		}
	}

	dagOut := make(map[string][]string, len(ids))
	dagIn := make(map[string][]string, len(ids))
	dagInDeg := make(map[string]int, len(ids))
	for _, e := range sortedEdges {
		if backEdge[e.FromID+"->"+e.ToID] {
			continue
		}
		dagOut[e.FromID] = append(dagOut[e.FromID], e.ToID)
		dagIn[e.ToID] = append(dagIn[e.ToID], e.FromID)
		dagInDeg[e.ToID]++
	}

	layer := make(map[string]int, len(ids))
	queue := make([]string, 0, len(ids))
	for _, id := range ids {
		if dagInDeg[id] == 0 {
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, v := range dagOut[u] {
			if layer[u]+1 > layer[v] {
				layer[v] = layer[u] + 1
			}
			dagInDeg[v]--
			if dagInDeg[v] == 0 {
				queue = append(queue, v)
			}
		}
	}

	maxLayer := 0
	for _, id := range ids {
		if layer[id] > maxLayer {
			maxLayer = layer[id]
		}
	}
	layers := make([][]string, maxLayer+1)
	for _, id := range ids {
		l := layer[id]
		layers[l] = append(layers[l], id)
	}

	// Barycenter sweeps reduce edge crossings between adjacent columns.
	posInLayer := func(l int) map[string]int {
		m := make(map[string]int, len(layers[l]))
		for i, id := range layers[l] {
			m[id] = i
		}
		return m
	}
	for pass := 0; pass < 3; pass++ {
		for l := 1; l <= maxLayer; l++ {
			prevPos := posInLayer(l - 1)
			sortByBarycenter(layers[l], dagIn, prevPos, byID)
		}
		for l := maxLayer - 1; l >= 0; l-- {
			nextPos := posInLayer(l + 1)
			sortByBarycenter(layers[l], dagOut, nextPos, byID)
		}
	}

	maxRows := 0
	for _, col := range layers {
		if len(col) > maxRows {
			maxRows = len(col)
		}
	}
	contentH := maxRows*layoutCardHeight + max(0, maxRows-1)*layoutRowGap
	nodeByID := make(map[string]LayoutNode, len(ids))
	nodes := make([]LayoutNode, 0, len(ids))

	for l, col := range layers {
		colH := len(col)*layoutCardHeight + max(0, len(col)-1)*layoutRowGap
		yOffset := layoutPadding + (contentH-colH)/2
		x := layoutPadding + l*(layoutCardWidth+layoutColGap)
		for row, id := range col {
			y := yOffset + row*(layoutCardHeight+layoutRowGap)
			ln := LayoutNode{
				ID:     id,
				Bug:    byID[id],
				Layer:  l,
				X:      x,
				Y:      y,
				Width:  layoutCardWidth,
				Height: layoutCardHeight,
			}
			nodeByID[id] = ln
			nodes = append(nodes, ln)
		}
	}

	totalW := layoutPadding*2 + (maxLayer+1)*layoutCardWidth + maxLayer*layoutColGap
	totalH := layoutPadding*2 + contentH
	if hasCycle {
		// Reserve vertical margin below cards for back-edge return arcs.
		totalH += 44
	}

	edges := make([]LayoutEdge, 0, len(sortedEdges))
	backIdx := 0
	for _, e := range sortedEdges {
		from, okFrom := nodeByID[e.FromID]
		to, okTo := nodeByID[e.ToID]
		if !okFrom || !okTo {
			continue
		}
		isBack := backEdge[e.FromID+"->"+e.ToID] || from.Layer > to.Layer
		var pts []LayoutPoint
		if isBack {
			arcY := totalH - 18 - (backIdx%3)*12
			backIdx++
			sx, sy := from.X+from.Width/2, from.Y+from.Height
			ex, ey := to.X+to.Width/2, to.Y+to.Height
			pts = []LayoutPoint{
				{X: sx, Y: sy},
				{X: sx, Y: arcY},
				{X: ex, Y: arcY},
				{X: ex, Y: ey},
			}
		} else if from.Layer == to.Layer {
			sx, sy := from.X+from.Width, from.Y+from.Height/2
			ex, ey := to.X+to.Width, to.Y+to.Height/2
			pts = []LayoutPoint{
				{X: sx, Y: sy},
				{X: sx + 48, Y: sy},
				{X: ex + 48, Y: ey},
				{X: ex, Y: ey},
			}
		} else {
			sx, sy := from.X+from.Width, from.Y+from.Height/2
			ex, ey := to.X, to.Y+to.Height/2
			dx := int(math.Max(40, float64(ex-sx)*0.5))
			pts = []LayoutPoint{
				{X: sx, Y: sy},
				{X: sx + dx, Y: sy},
				{X: ex - dx, Y: ey},
				{X: ex, Y: ey},
			}
		}
		edges = append(edges, LayoutEdge{
			FromID:     e.FromID,
			ToID:       e.ToID,
			Relation:   e.Relation,
			Note:       e.Note,
			IsBackEdge: isBack,
			Points:     pts,
		})
	}

	return &BugLayout{
		RootID:   g.RootID,
		Width:    totalW,
		Height:   totalH,
		Nodes:    nodes,
		Edges:    edges,
		HasCycle: g.HasCycle || hasCycle,
	}
}

func sortByBarycenter(col []string, neighbors map[string][]string, refPos map[string]int, byID map[string]TrackedBug) {
	scores := make(map[string]float64, len(col))
	for i, id := range col {
		sum := 0.0
		count := 0
		for _, nb := range neighbors[id] {
			if pos, ok := refPos[nb]; ok {
				sum += float64(pos)
				count++
			}
		}
		if count > 0 {
			scores[id] = sum / float64(count)
		} else {
			scores[id] = float64(i)
		}
	}
	sort.SliceStable(col, func(i, j int) bool {
		si, sj := scores[col[i]], scores[col[j]]
		if si != sj {
			return si < sj
		}
		return byID[col[i]].ID < byID[col[j]].ID
	})
}

func originColor(origin BugOrigin) string {
	switch origin {
	case OriginCompanyPatch:
		return "#f59e0b"
	case OriginInternal:
		return "#bc8cff"
	default:
		return "#58a6ff"
	}
}

func statusColor(status string) string {
	switch status {
	case "closed":
		return "#3fb950"
	case "patched":
		return "#d29922"
	case "open":
		return "#f85149"
	default:
		return "#8b949e"
	}
}

func relationStyle(rel BugRelation) (color, dash string) {
	switch rel {
	case RelBlocks, RelCausedBy:
		return "#f85149", ""
	case RelPatchedBy:
		return "#f59e0b", "6,4"
	case RelDuplicateOf:
		return "#8b949e", "2,4"
	case RelRelatesTo:
		return "#58a6ff", "4,4"
	default:
		return "#8b949e", ""
	}
}

func truncateText(s string, maxLen int) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) <= maxLen {
		return string(runes)
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// FormatGraphSVG renders a BugLayout as a standalone dark-theme SVG document.
func FormatGraphSVG(l *BugLayout) string {
	if l == nil || len(l.Nodes) == 0 {
		return `<svg xmlns="http://www.w3.org/2000/svg" width="420" height="80" viewBox="0 0 420 80"><rect width="420" height="80" fill="#0d1117"/><text x="20" y="45" fill="#8b949e" font-family="system-ui,sans-serif" font-size="14">No tracked bugs in graph.</text></svg>`
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`, l.Width, l.Height, l.Width, l.Height))
	sb.WriteString("\n<defs>\n")
	for _, rel := range ValidBugRelations() {
		col, _ := relationStyle(rel)
		sb.WriteString(fmt.Sprintf(`  <marker id="arrow-%s" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" fill="%s"/></marker>`+"\n", rel, col))
	}
	sb.WriteString("</defs>\n")
	sb.WriteString(fmt.Sprintf(`<rect width="%d" height="%d" fill="#0d1117"/>`+"\n", l.Width, l.Height))

	for _, e := range l.Edges {
		if len(e.Points) != 4 {
			continue
		}
		p0, p1, p2, p3 := e.Points[0], e.Points[1], e.Points[2], e.Points[3]
		col, dash := relationStyle(e.Relation)
		dashAttr := ""
		if dash != "" {
			dashAttr = fmt.Sprintf(` stroke-dasharray="%s"`, dash)
		}
		sb.WriteString(fmt.Sprintf(`<path d="M %d %d C %d %d, %d %d, %d %d" fill="none" stroke="%s" stroke-width="1.6"%s marker-end="url(#arrow-%s)"/>`+"\n",
			p0.X, p0.Y, p1.X, p1.Y, p2.X, p2.Y, p3.X, p3.Y, col, dashAttr, e.Relation))
		lx := (p0.X + p3.X) / 2
		ly := (p1.Y+p2.Y)/2 - 6
		if e.IsBackEdge {
			ly = p1.Y - 6
		}
		sb.WriteString(fmt.Sprintf(`<text x="%d" y="%d" text-anchor="middle" fill="%s" font-family="ui-monospace,monospace" font-size="10">%s</text>`+"\n",
			lx, ly, col, html.EscapeString(string(e.Relation))))
	}

	for _, n := range l.Nodes {
		oc := originColor(n.Bug.Origin)
		sc := statusColor(n.Bug.Status)
		stroke := "#30363d"
		if l.RootID != "" && n.ID == l.RootID {
			stroke = oc
		}
		sb.WriteString(fmt.Sprintf(`<g>` + "\n"))
		sb.WriteString(fmt.Sprintf(`  <rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="#161b22" stroke="%s" stroke-width="1.4"/>`+"\n",
			n.X, n.Y, n.Width, n.Height, stroke))
		sb.WriteString(fmt.Sprintf(`  <rect x="%d" y="%d" width="5" height="%d" rx="2" fill="%s"/>`+"\n",
			n.X, n.Y, n.Height, oc))
		sb.WriteString(fmt.Sprintf(`  <circle cx="%d" cy="%d" r="4" fill="%s"/>`+"\n",
			n.X+18, n.Y+20, sc))
		sb.WriteString(fmt.Sprintf(`  <text x="%d" y="%d" fill="#f0f6fc" font-family="system-ui,sans-serif" font-size="12" font-weight="600">%s</text>`+"\n",
			n.X+28, n.Y+24, html.EscapeString(truncateText(n.Bug.Package, 22))))
		sb.WriteString(fmt.Sprintf(`  <text x="%d" y="%d" text-anchor="end" fill="#8b949e" font-family="ui-monospace,monospace" font-size="10">%s</text>`+"\n",
			n.X+n.Width-10, n.Y+24, html.EscapeString(shortID(n.ID))))
		sb.WriteString(fmt.Sprintf(`  <text x="%d" y="%d" fill="#c9d1d9" font-family="system-ui,sans-serif" font-size="11">%s</text>`+"\n",
			n.X+14, n.Y+45, html.EscapeString(truncateText(string(n.Bug.Title), 34))))
		sb.WriteString(fmt.Sprintf(`  <text x="%d" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="10">%s / %s</text>`+"\n",
			n.X+14, n.Y+64, oc, html.EscapeString(string(n.Bug.Origin)), html.EscapeString(n.Bug.Status)))
		sb.WriteString(`</g>` + "\n")
	}

	sb.WriteString("</svg>\n")
	return sb.String()
}

// FormatGraphTree renders g as a cargo-tree style terminal dependency tree.
func FormatGraphTree(g *BugGraph, opts TreeOptions) string {
	if g == nil || len(g.Nodes) == 0 {
		return "Bug graph is empty.\n"
	}

	byID := make(map[string]TrackedBug, len(g.Nodes))
	outgoing := make(map[string][]BugGraphEdge, len(g.Nodes))
	incoming := make(map[string][]BugGraphEdge, len(g.Nodes))
	for _, n := range g.Nodes {
		byID[n.Bug.ID] = n.Bug
		outCopy := make([]BugGraphEdge, len(n.Outgoing))
		copy(outCopy, n.Outgoing)
		sort.Slice(outCopy, func(i, j int) bool {
			if outCopy[i].Relation != outCopy[j].Relation {
				return outCopy[i].Relation < outCopy[j].Relation
			}
			return outCopy[i].ToID < outCopy[j].ToID
		})
		outgoing[n.Bug.ID] = outCopy

		inCopy := make([]BugGraphEdge, len(n.Incoming))
		copy(inCopy, n.Incoming)
		sort.Slice(inCopy, func(i, j int) bool {
			if inCopy[i].Relation != inCopy[j].Relation {
				return inCopy[i].Relation < inCopy[j].Relation
			}
			return inCopy[i].FromID < inCopy[j].FromID
		})
		incoming[n.Bug.ID] = inCopy
	}

	branchMid, branchLast, pipe, blank := "├── ", "└── ", "│   ", "    "
	arrow := "──► "
	cycleMark := "↺ cycle"
	if opts.ASCII {
		branchMid, branchLast, pipe, blank = "|-- ", "`-- ", "|   ", "    "
		arrow = "--> "
		cycleMark = "(cycle)"
	}

	colorize := func(code, s string) string {
		if !opts.Color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}

	formatNode := func(b TrackedBug) string {
		oCode := "34" // blue upstream
		if b.Origin == OriginCompanyPatch {
			oCode = "33" // amber patch
		} else if b.Origin == OriginInternal {
			oCode = "35" // magenta internal
		}
		sDot := "●"
		if opts.ASCII {
			sDot = "*"
		}
		sCode := "31" // red open
		if b.Status == "closed" {
			sCode = "32"
		} else if b.Status == "patched" {
			sCode = "33"
		} else if b.Status == "unknown" {
			sCode = "90"
		}
		tag := colorize(oCode, fmt.Sprintf("[%s/%s]", b.Origin, b.Status))
		pkg := colorize("1", b.Package)
		idStr := colorize("90", "("+shortID(b.ID)+")")
		return fmt.Sprintf("%s %s %s %s %s", colorize(sCode, sDot), pkg, tag, b.Title, idStr)
	}

	var roots []string
	if g.RootID != "" {
		if _, ok := byID[g.RootID]; ok {
			roots = append(roots, g.RootID)
		}
	} else {
		for _, n := range g.Nodes {
			if len(incoming[n.Bug.ID]) == 0 {
				roots = append(roots, n.Bug.ID)
			}
		}
		sort.Slice(roots, func(i, j int) bool {
			a, b := byID[roots[i]], byID[roots[j]]
			if a.Package != b.Package {
				return a.Package < b.Package
			}
			return a.ID < b.ID
		})
	}

	var sb strings.Builder
	visited := make(map[string]bool)
	inStack := make(map[string]bool)

	var renderOut func(id, prefix string)
	renderOut = func(id, prefix string) {
		inStack[id] = true
		visited[id] = true
		edges := outgoing[id]
		for i, e := range edges {
			isLast := i == len(edges)-1
			connector := branchMid
			childPrefix := prefix + pipe
			if isLast {
				connector = branchLast
				childPrefix = prefix + blank
			}
			target := byID[e.ToID]
			edgeLabel := colorize("90", string(e.Relation)+" "+arrow)
			note := ""
			if e.Note != "" {
				note = " " + colorize("90", "{"+e.Note+"}")
			}
			if inStack[e.ToID] {
				sb.WriteString(prefix + colorize("90", connector) + edgeLabel + formatNode(target) + " " + colorize("31", cycleMark) + note + "\n")
				continue
			}
			if visited[e.ToID] {
				sb.WriteString(prefix + colorize("90", connector) + edgeLabel + formatNode(target) + " " + colorize("90", "(seen above)") + note + "\n")
				continue
			}
			sb.WriteString(prefix + colorize("90", connector) + edgeLabel + formatNode(target) + note + "\n")
			renderOut(e.ToID, childPrefix)
		}
		delete(inStack, id)
	}

	if g.RootID != "" {
		sb.WriteString(colorize("1", fmt.Sprintf("Bug Dependency Chain (root: %s, nodes: %d, edges: %d)", shortID(g.RootID), len(g.Nodes), len(g.Edges))))
	} else {
		sb.WriteString(colorize("1", fmt.Sprintf("Bug Dependency Graph (nodes: %d, edges: %d)", len(g.Nodes), len(g.Edges))))
	}
	if g.HasCycle {
		sb.WriteString(" " + colorize("31", cycleMark))
	}
	sb.WriteString("\n\n")

	for _, r := range roots {
		if visited[r] {
			continue
		}
		sb.WriteString(formatNode(byID[r]) + "\n")
		renderOut(r, "")
		sb.WriteString("\n")
	}

	// Render remaining nodes that are trapped inside pure cycles.
	for _, n := range g.Nodes {
		if visited[n.Bug.ID] {
			continue
		}
		sb.WriteString(formatNode(n.Bug) + "\n")
		renderOut(n.Bug.ID, "")
		sb.WriteString("\n")
	}

	if g.RootID != "" && len(incoming[g.RootID]) > 0 {
		sb.WriteString(colorize("90", "Incoming edges to root:\n"))
		for i, e := range incoming[g.RootID] {
			conn := branchMid
			if i == len(incoming[g.RootID])-1 {
				conn = branchLast
			}
			src := byID[e.FromID]
			edgeLabel := colorize("90", string(e.Relation)+" "+arrow+"(root)")
			sb.WriteString(colorize("90", conn) + formatNode(src) + " " + edgeLabel + "\n")
		}
	}

	return strings.TrimRight(sb.String(), "\n") + "\n"
}
