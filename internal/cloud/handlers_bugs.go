package cloud

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/riccivr/bugrouter/internal/adapter"
	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/resolver"
	"github.com/riccivr/bugrouter/internal/scrubber"
)

// CreateBugRequest defines the payload for POST /api/v1/bugs.
type CreateBugRequest struct {
	Package     string            `json:"package"`
	Ecosystem   string            `json:"ecosystem,omitempty"`
	Title       string            `json:"title"`
	Summary     string            `json:"summary,omitempty"`
	Origin      adapter.BugOrigin `json:"origin,omitempty"`
	Status      string            `json:"status,omitempty"`
	UpstreamURL string            `json:"upstream_url,omitempty"`
	ExternalID  string            `json:"external_id,omitempty"`
	PatchID     string            `json:"patch_id,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
}

// LinkBugRequest defines the payload for linking/unlinking two tracked bugs.
type LinkBugRequest struct {
	TargetID string              `json:"target_id"`
	Relation adapter.BugRelation `json:"relation"`
	Note     string              `json:"note,omitempty"`
}

// PrecheckBugRequest defines the payload for POST /api/v1/bugs/precheck.
type PrecheckBugRequest struct {
	Query       string `json:"query"`
	Title       string `json:"title"`
	Summary     string `json:"summary,omitempty"`
	UpstreamURL string `json:"upstream_url,omitempty"`
}

func (s *Server) handleListBugs(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("[]")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	q := r.URL.Query()
	bugs, err := s.bugStore.List(adapter.BugFilter{
		Package: q.Get("package"),
		Origin:  adapter.BugOrigin(q.Get("origin")),
		Status:  q.Get("status"),
		Tag:     q.Get("tag"),
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("list bugs: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(bugs); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleCreateBug(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	var req CreateBugRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024)).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
		return
	}
	bug, created, err := s.bugStore.Add(adapter.AddBugInput{
		Package:     req.Package,
		Ecosystem:   req.Ecosystem,
		Title:       req.Title,
		Summary:     req.Summary,
		Origin:      req.Origin,
		Status:      req.Status,
		UpstreamURL: req.UpstreamURL,
		ExternalID:  req.ExternalID,
		PatchID:     req.PatchID,
		Tags:        req.Tags,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.recordAuditAndNotify(r.Context(), AuditEvent{
		Timestamp: time.Now().UTC(),
		Action:    "bug.recorded",
		DraftID:   bug.ID,
		Target:    bug.Package,
		RemoteIP:  extractRemoteIP(r),
	})
	statusCode := http.StatusOK
	if created {
		statusCode = http.StatusCreated
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if err := json.NewEncoder(w).Encode(map[string]any{
		"created": created,
		"bug":     bug,
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleGetBug(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing bug id", http.StatusBadRequest)
		return
	}
	bug, err := s.bugStore.Get(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(bug); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleUpdateBug(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing bug id", http.StatusBadRequest)
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
		return
	}
	bug, err := s.bugStore.UpdateStatus(id, req.Status)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(bug); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleDeleteBug(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing bug id", http.StatusBadRequest)
		return
	}
	if err := s.bugStore.Remove(id); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{
		"status": "deleted",
		"id":     id,
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleLinkBug(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var req LinkBugRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
		return
	}
	if err := s.bugStore.Link(id, req.TargetID, req.Relation, req.Note); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	bug, err := s.bugStore.Get(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(bug); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleUnlinkBug(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var req LinkBugRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
		return
	}
	if err := s.bugStore.Unlink(id, req.TargetID, req.Relation); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{"status": "unlinked"}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleBugGraph(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	root := strings.TrimSpace(r.URL.Query().Get("root"))
	g, err := s.bugStore.Graph(root)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) {
	case "mermaid":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if _, err := w.Write([]byte(adapter.FormatGraphMermaid(g))); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	case "svg":
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		if _, err := w.Write([]byte(adapter.FormatGraphSVG(adapter.LayoutGraph(g)))); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	case "layout":
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(adapter.LayoutGraph(g)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(g); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleCheckBugs(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	results, err := s.bugStore.CheckUpstreamStatuses(r.Context(), s.httpClient, q.Get("id"), q.Get("package"))
	if err != nil {
		http.Error(w, fmt.Sprintf("check bugs: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(results); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleSyncBugsFromPatches(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil || s.patchStore == nil {
		http.Error(w, "bug or patch store not configured", http.StatusInternalServerError)
		return
	}
	added, linked, err := s.bugStore.SyncFromPatches(s.patchStore)
	if err != nil {
		http.Error(w, fmt.Sprintf("sync patches: %v", err), http.StatusInternalServerError)
		return
	}
	if added == nil {
		added = []adapter.TrackedBug{}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"added":  added,
		"linked": linked,
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handlePrecheckBug(w http.ResponseWriter, r *http.Request) {
	if s.bugStore == nil {
		http.Error(w, "bug store not configured", http.StatusInternalServerError)
		return
	}
	var req PrecheckBugRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid json payload: %v", err), http.StatusBadRequest)
		return
	}
	req.Query = strings.TrimSpace(req.Query)
	req.Title = strings.TrimSpace(req.Title)
	if req.Query == "" || req.Title == "" {
		http.Error(w, "query and title are required", http.StatusBadRequest)
		return
	}

	target := resolver.Target{CanonicalName: req.Query, Query: req.Query}
	if s.resolver != nil {
		if t, err := s.resolver.Resolve(r.Context(), req.Query); err == nil && t != nil {
			target = *t
		}
	}

	var dups []dedup.ExistingIssue
	if s.dedupFinder != nil {
		if d, err := s.dedupFinder.FindDuplicates(r.Context(), target, scrubber.Scrub(req.Title)); err == nil {
			dups = d
		}
	}

	res, err := s.bugStore.PrecheckAndTrack(target, req.Title, req.Summary, "", dups, s.patchStore, adapter.PrecheckOptions{
		UpstreamURL: req.UpstreamURL,
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("precheck bug: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(res); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
