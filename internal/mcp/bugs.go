package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/riccivr/bugrouter/internal/adapter"
	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/resolver"
	"github.com/riccivr/bugrouter/internal/scrubber"
)

func bugToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "check_known_bug",
			"description": "PRE-CREATION GATE: Checks the local cross-package bug database and upstream issue tracker for an existing bug report. If found, records it in bugs.json (and links matching company patches) before any new bug draft is created.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{
						"type":        "string",
						"description": "Package name, binary name, repository URL, or domain",
					},
					"title": map[string]any{
						"type":        "string",
						"description": "Bug title or symptom description to check",
					},
					"summary": map[string]any{
						"type":        "string",
						"description": "Optional summary for extra context",
					},
					"upstream_url": map[string]any{
						"type":        "string",
						"description": "Optional known upstream issue URL for exact lookup",
					},
				},
				"required": []string{"query", "title"},
			},
		},
		{
			"name":        "list_tracked_bugs",
			"description": "Lists bugs stored in the local cross-package bug database (upstream tracked issues, company patches, and internal bugs).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"package": map[string]any{
						"type":        "string",
						"description": "Optional package name substring filter",
					},
					"origin": map[string]any{
						"type":        "string",
						"description": "Optional origin filter: upstream, company_patch, internal",
					},
					"status": map[string]any{
						"type":        "string",
						"description": "Optional status filter: open, closed, patched, unknown",
					},
					"tag": map[string]any{
						"type":        "string",
						"description": "Optional tag filter",
					},
				},
			},
		},
		{
			"name":        "link_tracked_bugs",
			"description": "Links two bugs in the dependency graph with a directed edge (blocks, depends_on, caused_by, duplicate_of, patched_by, relates_to).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"from_id": map[string]any{
						"type":        "string",
						"description": "Source bug ID or prefix",
					},
					"relation": map[string]any{
						"type":        "string",
						"description": "Edge relation: blocks, depends_on, caused_by, duplicate_of, patched_by, relates_to",
					},
					"to_id": map[string]any{
						"type":        "string",
						"description": "Target bug ID or prefix",
					},
					"note": map[string]any{
						"type":        "string",
						"description": "Optional note explaining the dependency",
					},
				},
				"required": []string{"from_id", "relation", "to_id"},
			},
		},
		{
			"name":        "get_bug_graph",
			"description": "Returns the cross-package bug dependency graph (full or rooted at a specific bug ID), including cycle detection.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"root_id": map[string]any{
						"type":        "string",
						"description": "Optional bug ID to return only its connected dependency chain",
					},
					"format": map[string]any{
						"type":        "string",
						"description": "Output format: json (default) or mermaid",
					},
				},
			},
		},
		{
			"name":        "check_tracked_bugs",
			"description": "Queries upstream trackers for tracked bugs, persists updated states into bugs.json, and lists any dependent bugs or company patches that become unblocked.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id": map[string]any{
						"type":        "string",
						"description": "Optional bug ID prefix filter",
					},
					"package": map[string]any{
						"type":        "string",
						"description": "Optional package name substring filter",
					},
				},
			},
		},
	}
}

func (s *Server) handleCheckKnownBug(ctx context.Context, raw json.RawMessage) toolCallResult {
	if s.bugStore == nil {
		return mcpError("bug store not configured")
	}
	var args struct {
		Query       string `json:"query"`
		Title       string `json:"title"`
		Summary     string `json:"summary"`
		UpstreamURL string `json:"upstream_url"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return mcpError(fmt.Sprintf("parse arguments: %v", err))
	}
	args.Query = strings.TrimSpace(args.Query)
	args.Title = strings.TrimSpace(args.Title)
	if args.Query == "" || args.Title == "" {
		return mcpError("query and title parameters are required")
	}

	target := resolver.Target{CanonicalName: args.Query, Query: args.Query}
	if s.resolver != nil {
		if t, err := s.resolver.Resolve(ctx, args.Query); err == nil && t != nil {
			target = *t
		}
	}

	var dups []dedup.ExistingIssue
	if s.dedupFinder != nil {
		if d, err := s.dedupFinder.FindDuplicates(ctx, target, scrubber.Scrub(args.Title)); err == nil {
			dups = d
		}
	}

	res, err := s.bugStore.PrecheckAndTrack(target, args.Title, args.Summary, "", dups, s.patchStore, adapter.PrecheckOptions{
		UpstreamURL: args.UpstreamURL,
	})
	if err != nil {
		return mcpError(fmt.Sprintf("precheck bug: %v", err))
	}
	return mcpJSON(res)
}

func (s *Server) handleListTrackedBugs(raw json.RawMessage) toolCallResult {
	if s.bugStore == nil {
		return mcpError("bug store not configured")
	}
	var args struct {
		Package string `json:"package"`
		Origin  string `json:"origin"`
		Status  string `json:"status"`
		Tag     string `json:"tag"`
	}
	if len(raw) > 0 && string(raw) != "{}" && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return mcpError(fmt.Sprintf("parse arguments: %v", err))
		}
	}
	bugs, err := s.bugStore.List(adapter.BugFilter{
		Package: args.Package,
		Origin:  adapter.BugOrigin(args.Origin),
		Status:  args.Status,
		Tag:     args.Tag,
	})
	if err != nil {
		return mcpError(fmt.Sprintf("list tracked bugs: %v", err))
	}
	return mcpJSON(bugs)
}

func (s *Server) handleLinkTrackedBugs(raw json.RawMessage) toolCallResult {
	if s.bugStore == nil {
		return mcpError("bug store not configured")
	}
	var args struct {
		FromID   string `json:"from_id"`
		Relation string `json:"relation"`
		ToID     string `json:"to_id"`
		Note     string `json:"note"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return mcpError(fmt.Sprintf("parse arguments: %v", err))
	}
	if err := s.bugStore.Link(args.FromID, args.ToID, adapter.BugRelation(args.Relation), args.Note); err != nil {
		return mcpError(fmt.Sprintf("link bugs: %v", err))
	}
	bug, err := s.bugStore.Get(args.FromID)
	if err != nil {
		return mcpError(fmt.Sprintf("load source bug: %v", err))
	}
	return mcpJSON(bug)
}

func (s *Server) handleGetBugGraph(raw json.RawMessage) toolCallResult {
	if s.bugStore == nil {
		return mcpError("bug store not configured")
	}
	var args struct {
		RootID string `json:"root_id"`
		Format string `json:"format"`
	}
	if len(raw) > 0 && string(raw) != "{}" && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return mcpError(fmt.Sprintf("parse arguments: %v", err))
		}
	}
	g, err := s.bugStore.Graph(args.RootID)
	if err != nil {
		return mcpError(fmt.Sprintf("build bug graph: %v", err))
	}
	if strings.EqualFold(args.Format, "mermaid") {
		return toolCallResult{
			Content: []toolContent{{Type: "text", Text: adapter.FormatGraphMermaid(g)}},
		}
	}
	return mcpJSON(g)
}

func (s *Server) handleCheckTrackedBugs(ctx context.Context, raw json.RawMessage) toolCallResult {
	if s.bugStore == nil {
		return mcpError("bug store not configured")
	}
	var args struct {
		ID      string `json:"id"`
		Package string `json:"package"`
	}
	if len(raw) > 0 && string(raw) != "{}" && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return mcpError(fmt.Sprintf("parse arguments: %v", err))
		}
	}
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	results, err := s.bugStore.CheckUpstreamStatuses(checkCtx, s.httpClient, args.ID, args.Package)
	if err != nil {
		return mcpError(fmt.Sprintf("check tracked bugs: %v", err))
	}
	return mcpJSON(results)
}

func mcpError(msg string) toolCallResult {
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func mcpJSON(v any) toolCallResult {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcpError(fmt.Sprintf("marshal json: %v", err))
	}
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: string(data)}},
	}
}
