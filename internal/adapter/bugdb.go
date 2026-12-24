package adapter

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/httpx"
	"github.com/riccivr/bugrouter/internal/resolver"
	"github.com/riccivr/bugrouter/internal/scrubber"
)

// BugOrigin classifies where a tracked bug lives and who owns the fix.
type BugOrigin string

const (
	OriginUpstream     BugOrigin = "upstream"
	OriginCompanyPatch BugOrigin = "company_patch"
	OriginInternal     BugOrigin = "internal"
)

// BugRelation describes a directed edge between two tracked bugs.
type BugRelation string

const (
	RelBlocks      BugRelation = "blocks"
	RelDependsOn   BugRelation = "depends_on"
	RelCausedBy    BugRelation = "caused_by"
	RelDuplicateOf BugRelation = "duplicate_of"
	RelPatchedBy   BugRelation = "patched_by"
	RelRelatesTo   BugRelation = "relates_to"
)

// ValidBugRelations enumerates accepted edge relation names.
func ValidBugRelations() []BugRelation {
	return []BugRelation{
		RelBlocks,
		RelDependsOn,
		RelCausedBy,
		RelDuplicateOf,
		RelPatchedBy,
		RelRelatesTo,
	}
}

func isValidRelation(rel BugRelation) bool {
	switch rel {
	case RelBlocks, RelDependsOn, RelCausedBy, RelDuplicateOf, RelPatchedBy, RelRelatesTo:
		return true
	default:
		return false
	}
}

// BugEdge links one TrackedBug to another inside the dependency graph.
type BugEdge struct {
	TargetID  string      `json:"target_id"`
	Relation  BugRelation `json:"relation"`
	Note      string      `json:"note,omitempty"`
	CreatedAt time.Time   `json:"created_at"`
}

// TrackedBug is a persistent record in the local cross-package bug database.
type TrackedBug struct {
	ID            string                `json:"id"`
	Package       string                `json:"package"`
	Ecosystem     string                `json:"ecosystem,omitempty"`
	Title         scrubber.ScrubbedText `json:"title"`
	Summary       scrubber.ScrubbedText `json:"summary,omitempty"`
	Origin        BugOrigin             `json:"origin"`
	Status        string                `json:"status"` // open, closed, patched, unknown
	UpstreamURL   string                `json:"upstream_url,omitempty"`
	ExternalID    string                `json:"external_id,omitempty"`
	PatchID       string                `json:"patch_id,omitempty"`
	Edges         []BugEdge             `json:"edges,omitempty"`
	Tags          []string              `json:"tags,omitempty"`
	CreatedAt     time.Time             `json:"created_at"`
	UpdatedAt     time.Time             `json:"updated_at"`
	LastCheckedAt *time.Time            `json:"last_checked_at,omitempty"`
}

// AddBugInput carries fields for inserting or merging a tracked bug.
type AddBugInput struct {
	Package     string
	Ecosystem   string
	Title       string
	Summary     string
	Origin      BugOrigin
	Status      string
	UpstreamURL string
	ExternalID  string
	PatchID     string
	Tags        []string
}

// BugFilter narrows results returned by BugStore.List.
type BugFilter struct {
	Package string
	Origin  BugOrigin
	Status  string
	Tag     string
}

// BugMatch represents a matching bug discovered locally or upstream.
type BugMatch struct {
	Bug    TrackedBug `json:"bug"`
	Source string     `json:"source"` // "local_db" or "upstream"
	Score  float64    `json:"score"`
}

// PrecheckOptions configures duplicate gating thresholds.
type PrecheckOptions struct {
	RecordThreshold float64
	BlockThreshold  float64
	UpstreamURL     string
}

// PrecheckResult summarizes the pre-creation bug check and any recorded entries.
type PrecheckResult struct {
	Exists   bool         `json:"exists"`
	Action   string       `json:"action"` // "proceed", "tracked_existing", "blocked_existing"
	Reason   string       `json:"reason,omitempty"`
	Matches  []BugMatch   `json:"matches,omitempty"`
	Recorded []TrackedBug `json:"recorded,omitempty"`
}

// BugGraphEdge is a flat directed edge in a projected BugGraph.
type BugGraphEdge struct {
	FromID   string      `json:"from_id"`
	ToID     string      `json:"to_id"`
	Relation BugRelation `json:"relation"`
	Note     string      `json:"note,omitempty"`
}

// BugGraphNode pairs a tracked bug with its incident graph edges.
type BugGraphNode struct {
	Bug      TrackedBug     `json:"bug"`
	Outgoing []BugGraphEdge `json:"outgoing,omitempty"`
	Incoming []BugGraphEdge `json:"incoming,omitempty"`
}

// BugGraph represents the full or root-scoped bug dependency chain.
type BugGraph struct {
	RootID   string         `json:"root_id,omitempty"`
	Nodes    []BugGraphNode `json:"nodes"`
	Edges    []BugGraphEdge `json:"edges"`
	HasCycle bool           `json:"has_cycle"`
}

// BugCheckResult captures an upstream status refresh for one tracked bug.
type BugCheckResult struct {
	Bug           TrackedBug `json:"bug"`
	PreviousState string     `json:"previous_state"`
	UpstreamState string     `json:"upstream_state"`
	Changed       bool       `json:"changed"`
	UnblockedIDs  []string   `json:"unblocked_ids,omitempty"`
	CheckError    string     `json:"check_error,omitempty"`
}

// BugStore manages atomic storage for the local bug database and dependency graph.
type BugStore struct {
	path string
	mu   sync.Mutex
}

// DefaultBugDBPath returns the canonical path for bugs.json.
func DefaultBugDBPath() string {
	if env := os.Getenv("BUGROUTER_BUGDB_FILE"); env != "" {
		return env
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "bugrouter", "bugs.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "bugrouter", "bugs.json")
	}
	return filepath.Join(os.TempDir(), "bugrouter", "bugs.json")
}

// NewBugStore creates a BugStore backed by path, or DefaultBugDBPath if empty.
func NewBugStore(path string) *BugStore {
	if path == "" {
		path = DefaultBugDBPath()
	}
	return &BugStore{path: path}
}

// Path returns the backing JSON file path.
func (s *BugStore) Path() string {
	return s.path
}

func normalizeIssueURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimRight(strings.ToLower(trimmed), "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

func normalizeBugStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "open", "opened", "new", "reopened", "confirmed", "assigned":
		return "open"
	case "closed", "resolved", "fixed", "done", "verified":
		return "closed"
	case "patched":
		return "patched"
	default:
		if strings.TrimSpace(raw) == "" {
			return "open"
		}
		return "unknown"
	}
}

func isResolvedStatus(status string) bool {
	return status == "closed" || status == "patched"
}

func normalizeOrigin(raw BugOrigin) BugOrigin {
	switch BugOrigin(strings.ToLower(strings.TrimSpace(string(raw)))) {
	case OriginCompanyPatch, "patch", "company":
		return OriginCompanyPatch
	case OriginInternal:
		return OriginInternal
	default:
		return OriginUpstream
	}
}

func mergeTags(existing, incoming []string) []string {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(existing)+len(incoming))
	var out []string
	for _, list := range [][]string{existing, incoming} {
		for _, t := range list {
			norm := strings.ToLower(strings.TrimSpace(t))
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}

func generateBugID(existing map[string]bool) (string, error) {
	for {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("generate bug id: %w", err)
		}
		id := hex.EncodeToString(b)
		if !existing[id] {
			return id, nil
		}
	}
}

// Add inserts a new bug or merges into an existing entry matching URL or (package, external_id).
// It returns the stored bug and true if a new record was created.
func (s *BugStore) Add(in AddBugInput) (*TrackedBug, bool, error) {
	pkg := strings.TrimSpace(in.Package)
	title := scrubber.Scrub(strings.TrimSpace(in.Title))
	if pkg == "" {
		return nil, false, errors.New("package is required")
	}
	if strings.TrimSpace(string(title)) == "" {
		return nil, false, errors.New("title is required")
	}

	origin := normalizeOrigin(in.Origin)
	status := normalizeBugStatus(in.Status)
	normURL := normalizeIssueURL(in.UpstreamURL)
	extID := strings.TrimSpace(in.ExternalID)
	patchID := strings.TrimSpace(in.PatchID)
	eco := strings.ToLower(strings.TrimSpace(in.Ecosystem))
	summary := scrubber.Scrub(strings.TrimSpace(in.Summary))

	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil && !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("read bugs: %w", err)
	}

	matchIdx := findExistingBugIndex(bugs, pkg, normURL, extID, patchID)
	now := time.Now().UTC()
	if matchIdx >= 0 {
		b := &bugs[matchIdx]
		if b.Ecosystem == "" && eco != "" {
			b.Ecosystem = eco
		}
		if b.Summary == "" && summary != "" {
			b.Summary = summary
		}
		if b.UpstreamURL == "" && normURL != "" {
			b.UpstreamURL = normURL
		}
		if b.ExternalID == "" && extID != "" {
			b.ExternalID = extID
		}
		if b.PatchID == "" && patchID != "" {
			b.PatchID = patchID
		}
		if in.Status != "" {
			b.Status = status
		}
		if in.Origin != "" && b.Origin == OriginUpstream && origin != OriginUpstream {
			b.Origin = origin
		}
		b.Tags = mergeTags(b.Tags, in.Tags)
		b.UpdatedAt = now
		if err := s.writeBugsLocked(bugs); err != nil {
			return nil, false, err
		}
		cp := *b
		return &cp, false, nil
	}

	existingIDs := make(map[string]bool, len(bugs))
	for _, b := range bugs {
		existingIDs[b.ID] = true
	}
	id, err := generateBugID(existingIDs)
	if err != nil {
		return nil, false, err
	}

	bug := TrackedBug{
		ID:          id,
		Package:     pkg,
		Ecosystem:   eco,
		Title:       title,
		Summary:     summary,
		Origin:      origin,
		Status:      status,
		UpstreamURL: normURL,
		ExternalID:  extID,
		PatchID:     patchID,
		Tags:        mergeTags(nil, in.Tags),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	bugs = append([]TrackedBug{bug}, bugs...)
	if err := s.writeBugsLocked(bugs); err != nil {
		return nil, false, err
	}
	cp := bug
	return &cp, true, nil
}

func findExistingBugIndex(bugs []TrackedBug, pkg, normURL, extID, patchID string) int {
	for i := range bugs {
		if normURL != "" && bugs[i].UpstreamURL != "" && bugs[i].UpstreamURL == normURL {
			if bugs[i].PatchID == patchID {
				return i
			}
		}
	}
	if patchID != "" {
		for i := range bugs {
			if bugs[i].PatchID == patchID {
				return i
			}
		}
	}
	if extID != "" {
		for i := range bugs {
			if strings.EqualFold(bugs[i].Package, pkg) && strings.EqualFold(bugs[i].ExternalID, extID) {
				return i
			}
		}
	}
	return -1
}

// UpsertUpstream records or updates an upstream issue returned by dedup.Finder.
func (s *BugStore) UpsertUpstream(pkg, ecosystem string, issue dedup.ExistingIssue) (*TrackedBug, bool, error) {
	return s.Add(AddBugInput{
		Package:     pkg,
		Ecosystem:   ecosystem,
		Title:       issue.Title,
		Origin:      OriginUpstream,
		Status:      issue.State,
		UpstreamURL: issue.URL,
		ExternalID:  issue.ID,
	})
}

// Get retrieves a tracked bug by full ID, unique ID prefix, or exact URL.
func (s *BugStore) Get(idOrURL string) (*TrackedBug, error) {
	needle := strings.TrimSpace(idOrURL)
	if needle == "" {
		return nil, errors.New("bug id or url is required")
	}
	normNeedleURL := normalizeIssueURL(needle)

	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("bug %q: not found", needle)
		}
		return nil, fmt.Errorf("read bugs: %w", err)
	}

	idx, err := resolveBugIndex(bugs, needle, normNeedleURL)
	if err != nil {
		return nil, err
	}
	cp := bugs[idx]
	return &cp, nil
}

func resolveBugIndex(bugs []TrackedBug, needle, normNeedleURL string) (int, error) {
	for i := range bugs {
		if strings.EqualFold(bugs[i].ID, needle) {
			return i, nil
		}
	}
	if strings.Contains(needle, "://") {
		for i := range bugs {
			if bugs[i].UpstreamURL != "" && bugs[i].UpstreamURL == normNeedleURL {
				return i, nil
			}
		}
	}
	lowerNeedle := strings.ToLower(needle)
	var prefixHits []int
	for i := range bugs {
		if strings.HasPrefix(strings.ToLower(bugs[i].ID), lowerNeedle) {
			prefixHits = append(prefixHits, i)
		}
	}
	if len(prefixHits) == 1 {
		return prefixHits[0], nil
	}
	if len(prefixHits) > 1 {
		return -1, fmt.Errorf("bug prefix %q is ambiguous (%d matches)", needle, len(prefixHits))
	}
	return -1, fmt.Errorf("bug %q: not found", needle)
}

// List returns tracked bugs matching filter, sorted descending by UpdatedAt.
func (s *BugStore) List(filter BugFilter) ([]TrackedBug, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			return []TrackedBug{}, nil
		}
		return nil, fmt.Errorf("read bugs: %w", err)
	}

	pkgFilter := strings.ToLower(strings.TrimSpace(filter.Package))
	originFilter := strings.ToLower(strings.TrimSpace(string(filter.Origin)))
	statusFilter := strings.ToLower(strings.TrimSpace(filter.Status))
	tagFilter := strings.ToLower(strings.TrimSpace(filter.Tag))

	var out []TrackedBug
	for _, b := range bugs {
		if pkgFilter != "" && !strings.Contains(strings.ToLower(b.Package), pkgFilter) {
			continue
		}
		if originFilter != "" && !strings.EqualFold(string(b.Origin), originFilter) {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(b.Status, statusFilter) {
			continue
		}
		if tagFilter != "" && !hasTag(b.Tags, tagFilter) {
			continue
		}
		out = append(out, b)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if out == nil {
		out = []TrackedBug{}
	}
	return out, nil
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

// UpdateStatus updates the status of an existing tracked bug.
func (s *BugStore) UpdateStatus(id, status string) (*TrackedBug, error) {
	normStatus := normalizeBugStatus(status)
	if strings.TrimSpace(status) == "" {
		return nil, errors.New("status is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("bug %q: not found", id)
		}
		return nil, fmt.Errorf("read bugs: %w", err)
	}

	idx, err := resolveBugIndex(bugs, strings.TrimSpace(id), normalizeIssueURL(id))
	if err != nil {
		return nil, err
	}
	bugs[idx].Status = normStatus
	bugs[idx].UpdatedAt = time.Now().UTC()
	if err := s.writeBugsLocked(bugs); err != nil {
		return nil, err
	}
	cp := bugs[idx]
	return &cp, nil
}

// Link adds a directed edge from fromID to toID in the dependency graph.
func (s *BugStore) Link(fromID, toID string, relation BugRelation, note string) error {
	rel := BugRelation(strings.ToLower(strings.TrimSpace(string(relation))))
	if !isValidRelation(rel) {
		return fmt.Errorf("invalid relation %q (valid: blocks, depends_on, caused_by, duplicate_of, patched_by, relates_to)", relation)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("bug database is empty")
		}
		return fmt.Errorf("read bugs: %w", err)
	}

	fromIdx, err := resolveBugIndex(bugs, strings.TrimSpace(fromID), normalizeIssueURL(fromID))
	if err != nil {
		return fmt.Errorf("source %w", err)
	}
	toIdx, err := resolveBugIndex(bugs, strings.TrimSpace(toID), normalizeIssueURL(toID))
	if err != nil {
		return fmt.Errorf("target %w", err)
	}
	if fromIdx == toIdx {
		return errors.New("cannot link a bug to itself")
	}

	targetID := bugs[toIdx].ID
	for _, e := range bugs[fromIdx].Edges {
		if e.TargetID == targetID && e.Relation == rel {
			return nil
		}
	}

	now := time.Now().UTC()
	bugs[fromIdx].Edges = append(bugs[fromIdx].Edges, BugEdge{
		TargetID:  targetID,
		Relation:  rel,
		Note:      strings.TrimSpace(note),
		CreatedAt: now,
	})
	bugs[fromIdx].UpdatedAt = now
	return s.writeBugsLocked(bugs)
}

// Unlink removes a directed edge from fromID to toID matching relation.
func (s *BugStore) Unlink(fromID, toID string, relation BugRelation) error {
	rel := BugRelation(strings.ToLower(strings.TrimSpace(string(relation))))
	if !isValidRelation(rel) {
		return fmt.Errorf("invalid relation %q", relation)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("bug database is empty")
		}
		return fmt.Errorf("read bugs: %w", err)
	}

	fromIdx, err := resolveBugIndex(bugs, strings.TrimSpace(fromID), normalizeIssueURL(fromID))
	if err != nil {
		return fmt.Errorf("source %w", err)
	}
	toIdx, err := resolveBugIndex(bugs, strings.TrimSpace(toID), normalizeIssueURL(toID))
	if err != nil {
		return fmt.Errorf("target %w", err)
	}

	targetID := bugs[toIdx].ID
	var kept []BugEdge
	found := false
	for _, e := range bugs[fromIdx].Edges {
		if !found && e.TargetID == targetID && e.Relation == rel {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		return fmt.Errorf("edge %s -[%s]-> %s not found", bugs[fromIdx].ID, rel, targetID)
	}
	bugs[fromIdx].Edges = kept
	bugs[fromIdx].UpdatedAt = time.Now().UTC()
	return s.writeBugsLocked(bugs)
}

// Remove deletes a tracked bug and strips any incoming edges referencing it.
func (s *BugStore) Remove(idOrURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("bug %q: not found", idOrURL)
		}
		return fmt.Errorf("read bugs: %w", err)
	}

	idx, err := resolveBugIndex(bugs, strings.TrimSpace(idOrURL), normalizeIssueURL(idOrURL))
	if err != nil {
		return err
	}
	removedID := bugs[idx].ID

	var updated []TrackedBug
	for i, b := range bugs {
		if i == idx {
			continue
		}
		if len(b.Edges) > 0 {
			var kept []BugEdge
			for _, e := range b.Edges {
				if e.TargetID != removedID {
					kept = append(kept, e)
				}
			}
			b.Edges = kept
		}
		updated = append(updated, b)
	}
	return s.writeBugsLocked(updated)
}

// FindMatches checks the local bug database for entries matching url or (package, title).
func (s *BugStore) FindMatches(pkg, title, upstreamURL string, minScore float64) ([]BugMatch, error) {
	return s.findMatchesForTarget(resolver.Target{CanonicalName: pkg, Query: pkg}, title, upstreamURL, minScore)
}

func (s *BugStore) findMatchesForTarget(target resolver.Target, title, upstreamURL string, minScore float64) ([]BugMatch, error) {
	if minScore <= 0 {
		minScore = 0.35
	}
	normURL := normalizeIssueURL(upstreamURL)
	terms := dedup.ExtractSearchTerms(scrubber.Scrub(title))

	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			return []BugMatch{}, nil
		}
		return nil, fmt.Errorf("read bugs: %w", err)
	}

	var matches []BugMatch
	for _, b := range bugs {
		if normURL != "" && b.UpstreamURL != "" && b.UpstreamURL == normURL {
			matches = append(matches, BugMatch{
				Bug:    b,
				Source: "local_db",
				Score:  1.0,
			})
			continue
		}
		if !bugMatchesTarget(b, target) {
			continue
		}
		if len(terms) == 0 {
			continue
		}
		score := dedup.ScoreSimilarity(terms, string(b.Title))
		if score >= minScore {
			matches = append(matches, BugMatch{
				Bug:    b,
				Source: "local_db",
				Score:  score,
			})
		}
	}

	sortMatches(matches)
	return matches, nil
}

func bugMatchesTarget(b TrackedBug, target resolver.Target) bool {
	candidates := []string{
		strings.TrimSpace(target.CanonicalName),
		strings.TrimSpace(target.Query),
		strings.TrimSpace(target.RepositoryURL),
	}
	hasAny := false
	for _, c := range candidates {
		if c == "" {
			continue
		}
		hasAny = true
		if strings.EqualFold(b.Package, c) {
			return true
		}
		if strings.Contains(c, "://") && normalizeIssueURL(b.Package) == normalizeIssueURL(c) {
			return true
		}
	}
	if repoNorm := normalizeIssueURL(target.RepositoryURL); repoNorm != "" && b.UpstreamURL != "" {
		if strings.HasPrefix(b.UpstreamURL, repoNorm+"/") {
			return true
		}
	}
	return !hasAny
}

func sortMatches(matches []BugMatch) {
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		return matches[i].Bug.ID < matches[j].Bug.ID
	})
}

// PrecheckAndTrack checks the local bug database and upstream duplicate candidates before
// a new draft is created. Matching upstream issues are recorded into bugs.json and linked
// to matching local dependency patches when present.
func (s *BugStore) PrecheckAndTrack(
	target resolver.Target,
	title string,
	summary string,
	ecosystem string,
	dups []dedup.ExistingIssue,
	patchStore *PatchStore,
	opts PrecheckOptions,
) (*PrecheckResult, error) {
	recordThresh := opts.RecordThreshold
	if recordThresh <= 0 {
		recordThresh = 0.35
	}
	blockThresh := opts.BlockThreshold
	if blockThresh <= 0 {
		blockThresh = 0.50
	}

	pkg := strings.TrimSpace(target.CanonicalName)
	if pkg == "" {
		pkg = strings.TrimSpace(target.Query)
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	if eco == "" {
		eco = string(target.Layer)
	}

	result := &PrecheckResult{
		Action: "proceed",
	}

	matchByID := make(map[string]BugMatch)

	localMatches, err := s.findMatchesForTarget(target, title, opts.UpstreamURL, recordThresh)
	if err != nil {
		return nil, fmt.Errorf("search local bug db: %w", err)
	}
	for _, m := range localMatches {
		matchByID[m.Bug.ID] = m
	}

	recordedByID := make(map[string]TrackedBug)
	for _, dup := range dups {
		if dup.Score < recordThresh && normalizeIssueURL(dup.URL) == "" {
			continue
		}
		if dup.Score < recordThresh {
			continue
		}
		tracked, created, upsertErr := s.UpsertUpstream(pkg, eco, dup)
		if upsertErr != nil {
			return nil, fmt.Errorf("record upstream bug %s: %w", dup.ID, upsertErr)
		}
		if created {
			recordedByID[tracked.ID] = *tracked
		}
		if existing, ok := matchByID[tracked.ID]; !ok || dup.Score > existing.Score {
			matchByID[tracked.ID] = BugMatch{
				Bug:    *tracked,
				Source: "upstream",
				Score:  dup.Score,
			}
		}
	}

	// Auto-link any active company patch referencing a matched upstream issue URL.
	if patchStore != nil && len(matchByID) > 0 {
		patches, patchErr := patchStore.List()
		if patchErr == nil {
			for _, p := range patches {
				pNormURL := normalizeIssueURL(p.UpstreamIssueURL)
				if pNormURL == "" {
					continue
				}
				for id, m := range matchByID {
					if m.Bug.UpstreamURL != "" && m.Bug.UpstreamURL == pNormURL {
						patchBug, created, addErr := s.Add(AddBugInput{
							Package:     p.Dependency,
							Ecosystem:   p.Ecosystem,
							Title:       fmt.Sprintf("company patch: %s (%s)", p.Dependency, p.Reason),
							Summary:     p.Reason,
							Origin:      OriginCompanyPatch,
							Status:      patchStatusToBugStatus(p.Status),
							UpstreamURL: p.UpstreamIssueURL,
							PatchID:     p.ID,
						})
						if addErr == nil {
							if created {
								recordedByID[patchBug.ID] = *patchBug
							}
							if linkErr := s.Link(id, patchBug.ID, RelPatchedBy, "auto-linked from patches.json"); linkErr == nil {
								if refreshed, getErr := s.Get(id); getErr == nil {
									m.Bug = *refreshed
									matchByID[id] = m
								}
							}
						}
					}
				}
			}
		}
	}

	for _, m := range matchByID {
		result.Matches = append(result.Matches, m)
	}
	sortMatches(result.Matches)

	for _, r := range recordedByID {
		result.Recorded = append(result.Recorded, r)
	}
	sort.Slice(result.Recorded, func(i, j int) bool {
		return result.Recorded[i].ID < result.Recorded[j].ID
	})

	if len(result.Matches) > 0 {
		result.Exists = true
		top := result.Matches[0]
		if top.Score >= blockThresh {
			result.Action = "blocked_existing"
			result.Reason = fmt.Sprintf("bug already tracked as %s (%.0f%% match via %s): %s", top.Bug.ID, top.Score*100, top.Source, top.Bug.Title)
		} else {
			result.Action = "tracked_existing"
			result.Reason = fmt.Sprintf("related bug recorded as %s (%.0f%% match via %s)", top.Bug.ID, top.Score*100, top.Source)
		}
	}

	return result, nil
}

func patchStatusToBugStatus(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "reverted") {
		return "closed"
	}
	return "patched"
}

// SyncFromPatches imports DependencyPatch entries into bugs.json as company_patch nodes
// and links them to their corresponding upstream bug node when UpstreamIssueURL is set.
func (s *BugStore) SyncFromPatches(patchStore *PatchStore) ([]TrackedBug, int, error) {
	if patchStore == nil {
		return nil, 0, errors.New("patch store is required")
	}
	patches, err := patchStore.List()
	if err != nil {
		return nil, 0, fmt.Errorf("list patches: %w", err)
	}

	var synced []TrackedBug
	linked := 0
	for _, p := range patches {
		patchBug, created, err := s.Add(AddBugInput{
			Package:     p.Dependency,
			Ecosystem:   p.Ecosystem,
			Title:       fmt.Sprintf("company patch: %s (%s)", p.Dependency, p.Reason),
			Summary:     p.Reason,
			Origin:      OriginCompanyPatch,
			Status:      patchStatusToBugStatus(p.Status),
			UpstreamURL: p.UpstreamIssueURL,
			PatchID:     p.ID,
			Tags:        []string{"patch"},
		})
		if err != nil {
			return synced, linked, fmt.Errorf("sync patch %s: %w", p.ID, err)
		}
		if created {
			synced = append(synced, *patchBug)
		}

		if normURL := normalizeIssueURL(p.UpstreamIssueURL); normURL != "" {
			upBug, upCreated, upErr := s.Add(AddBugInput{
				Package:     p.Dependency,
				Ecosystem:   p.Ecosystem,
				Title:       fmt.Sprintf("upstream issue for %s", p.Dependency),
				Summary:     p.Reason,
				Origin:      OriginUpstream,
				Status:      "open",
				UpstreamURL: normURL,
			})
			if upErr == nil {
				if upCreated {
					synced = append(synced, *upBug)
				}
				if linkErr := s.Link(upBug.ID, patchBug.ID, RelPatchedBy, "synced from patches.json"); linkErr == nil {
					linked++
				}
			}
		}
	}
	return synced, linked, nil
}

// Graph returns the full bug dependency graph, or the connected chain around rootID.
func (s *BugStore) Graph(rootID string) (*BugGraph, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	bugs, err := s.readBugsLocked()
	if err != nil {
		if os.IsNotExist(err) {
			if strings.TrimSpace(rootID) != "" {
				return nil, fmt.Errorf("bug %q: not found", rootID)
			}
			return &BugGraph{Nodes: []BugGraphNode{}, Edges: []BugGraphEdge{}}, nil
		}
		return nil, fmt.Errorf("read bugs: %w", err)
	}

	byID := make(map[string]TrackedBug, len(bugs))
	outgoing := make(map[string][]BugGraphEdge, len(bugs))
	incoming := make(map[string][]BugGraphEdge, len(bugs))
	for _, b := range bugs {
		byID[b.ID] = b
	}
	for _, b := range bugs {
		for _, e := range b.Edges {
			if _, ok := byID[e.TargetID]; !ok {
				continue
			}
			ge := BugGraphEdge{
				FromID:   b.ID,
				ToID:     e.TargetID,
				Relation: e.Relation,
				Note:     e.Note,
			}
			outgoing[b.ID] = append(outgoing[b.ID], ge)
			incoming[e.TargetID] = append(incoming[e.TargetID], ge)
		}
	}

	included := make(map[string]bool)
	var resolvedRoot string
	if strings.TrimSpace(rootID) != "" {
		idx, err := resolveBugIndex(bugs, strings.TrimSpace(rootID), normalizeIssueURL(rootID))
		if err != nil {
			return nil, err
		}
		resolvedRoot = bugs[idx].ID
		queue := []string{resolvedRoot}
		included[resolvedRoot] = true
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, e := range outgoing[cur] {
				if !included[e.ToID] {
					included[e.ToID] = true
					queue = append(queue, e.ToID)
				}
			}
			for _, e := range incoming[cur] {
				if !included[e.FromID] {
					included[e.FromID] = true
					queue = append(queue, e.FromID)
				}
			}
		}
	} else {
		for _, b := range bugs {
			included[b.ID] = true
		}
	}

	var edges []BugGraphEdge
	var nodes []BugGraphNode
	adj := make(map[string][]string)

	for id := range included {
		b := byID[id]
		var outEdges, inEdges []BugGraphEdge
		for _, e := range outgoing[id] {
			if included[e.ToID] {
				outEdges = append(outEdges, e)
				edges = append(edges, e)
				adj[e.FromID] = append(adj[e.FromID], e.ToID)
			}
		}
		for _, e := range incoming[id] {
			if included[e.FromID] {
				inEdges = append(inEdges, e)
			}
		}
		nodes = append(nodes, BugGraphNode{
			Bug:      b,
			Outgoing: outEdges,
			Incoming: inEdges,
		})
	}

	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Bug.Package != nodes[j].Bug.Package {
			return nodes[i].Bug.Package < nodes[j].Bug.Package
		}
		return nodes[i].Bug.ID < nodes[j].Bug.ID
	})
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].FromID != edges[j].FromID {
			return edges[i].FromID < edges[j].FromID
		}
		if edges[i].ToID != edges[j].ToID {
			return edges[i].ToID < edges[j].ToID
		}
		return edges[i].Relation < edges[j].Relation
	})
	if nodes == nil {
		nodes = []BugGraphNode{}
	}
	if edges == nil {
		edges = []BugGraphEdge{}
	}

	return &BugGraph{
		RootID:   resolvedRoot,
		Nodes:    nodes,
		Edges:    edges,
		HasCycle: detectCycle(included, adj),
	}, nil
}

func detectCycle(included map[string]bool, adj map[string][]string) bool {
	// 0 = unvisited, 1 = visiting, 2 = visited
	color := make(map[string]int, len(included))
	var dfs func(u string) bool
	dfs = func(u string) bool {
		color[u] = 1
		for _, v := range adj[u] {
			if color[v] == 1 {
				return true
			}
			if color[v] == 0 && dfs(v) {
				return true
			}
		}
		color[u] = 2
		return false
	}
	for id := range included {
		if color[id] == 0 && dfs(id) {
			return true
		}
	}
	return false
}

// FormatGraphText renders a BugGraph as concise indented dependency lines.
func FormatGraphText(g *BugGraph) string {
	if g == nil || len(g.Nodes) == 0 {
		return "Bug graph is empty.\n"
	}
	var sb strings.Builder
	if g.RootID != "" {
		sb.WriteString(fmt.Sprintf("Bug Dependency Chain (root: %s, nodes: %d, edges: %d, cycle: %t)\n", g.RootID, len(g.Nodes), len(g.Edges), g.HasCycle))
	} else {
		sb.WriteString(fmt.Sprintf("Bug Dependency Graph (nodes: %d, edges: %d, cycle: %t)\n", len(g.Nodes), len(g.Edges), g.HasCycle))
	}
	for _, n := range g.Nodes {
		sb.WriteString(fmt.Sprintf("- [%s] %s (%s/%s) %s\n",
			n.Bug.ID, n.Bug.Package, n.Bug.Origin, n.Bug.Status, n.Bug.Title))
		for _, e := range n.Outgoing {
			note := ""
			if e.Note != "" {
				note = " (" + e.Note + ")"
			}
			sb.WriteString(fmt.Sprintf("    --[%s]--> %s%s\n", e.Relation, e.ToID, note))
		}
	}
	return sb.String()
}

// FormatGraphMermaid renders a BugGraph as a Mermaid flowchart.
func FormatGraphMermaid(g *BugGraph) string {
	var sb strings.Builder
	sb.WriteString("flowchart LR\n")
	if g == nil {
		return sb.String()
	}
	for _, n := range g.Nodes {
		label := fmt.Sprintf("%s: %s [%s/%s]", n.Bug.Package, sanitizeMermaidLabel(string(n.Bug.Title)), n.Bug.Origin, n.Bug.Status)
		sb.WriteString(fmt.Sprintf("  b_%s[\"%s\"]\n", n.Bug.ID, label))
	}
	for _, e := range g.Edges {
		sb.WriteString(fmt.Sprintf("  b_%s -->|%s| b_%s\n", e.FromID, e.Relation, e.ToID))
	}
	return sb.String()
}

func sanitizeMermaidLabel(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, `"`, "'")
	if len(s) > 48 {
		s = s[:45] + "..."
	}
	return s
}

// CheckUpstreamStatuses refreshes upstream issue states using a bounded 5-worker pool,
// persists updates to bugs.json, and identifies dependent bugs unblocked by newly closed issues.
func (s *BugStore) CheckUpstreamStatuses(ctx context.Context, client *httpx.Client, idFilter, pkgFilter string) ([]BugCheckResult, error) {
	if client == nil {
		client = httpx.NewClient(5 * time.Second)
	}

	s.mu.Lock()
	bugs, err := s.readBugsLocked()
	if err != nil {
		s.mu.Unlock()
		if os.IsNotExist(err) {
			return []BugCheckResult{}, nil
		}
		return nil, fmt.Errorf("read bugs: %w", err)
	}
	snapshot := make([]TrackedBug, len(bugs))
	copy(snapshot, bugs)
	s.mu.Unlock()

	var targets []TrackedBug
	needleID := strings.TrimSpace(idFilter)
	needlePkg := strings.ToLower(strings.TrimSpace(pkgFilter))
	for _, b := range snapshot {
		if b.UpstreamURL == "" {
			continue
		}
		if needleID != "" && !strings.HasPrefix(strings.ToLower(b.ID), strings.ToLower(needleID)) {
			continue
		}
		if needlePkg != "" && !strings.Contains(strings.ToLower(b.Package), needlePkg) {
			continue
		}
		targets = append(targets, b)
	}

	if len(targets) == 0 {
		return []BugCheckResult{}, nil
	}

	results := make([]BugCheckResult, len(targets))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup

	for i, tb := range targets {
		wg.Add(1)
		go func(idx int, b TrackedBug) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[idx] = BugCheckResult{
					Bug:           b,
					PreviousState: b.Status,
					UpstreamState: "unknown",
					CheckError:    ctx.Err().Error(),
				}
				return
			}
			defer func() { <-sem }()

			reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			u, parseErr := url.Parse(b.UpstreamURL)
			if parseErr != nil || u.Host == "" {
				msg := "invalid upstream url"
				if parseErr != nil {
					msg = parseErr.Error()
				}
				results[idx] = BugCheckResult{
					Bug:           b,
					PreviousState: b.Status,
					UpstreamState: "unknown",
					CheckError:    msg,
				}
				return
			}

			state, qErr := queryIssueState(reqCtx, client, u, b.UpstreamURL)
			if qErr != nil {
				results[idx] = BugCheckResult{
					Bug:           b,
					PreviousState: b.Status,
					UpstreamState: "unknown",
					CheckError:    qErr.Error(),
				}
				return
			}
			norm := normalizeBugStatus(state)
			results[idx] = BugCheckResult{
				Bug:           b,
				PreviousState: b.Status,
				UpstreamState: norm,
				Changed:       norm != b.Status,
			}
		}(i, tb)
	}
	wg.Wait()

	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	latest, readErr := s.readBugsLocked()
	if readErr != nil {
		return results, fmt.Errorf("reload bugs: %w", readErr)
	}
	idxByID := make(map[string]int, len(latest))
	for i := range latest {
		idxByID[latest[i].ID] = i
	}

	dirty := false
	for i := range results {
		if results[i].CheckError != "" || results[i].UpstreamState == "unknown" {
			continue
		}
		idx, ok := idxByID[results[i].Bug.ID]
		if !ok {
			continue
		}
		prev := latest[idx].Status
		checkedAt := now
		latest[idx].LastCheckedAt = &checkedAt
		latest[idx].Status = results[i].UpstreamState
		latest[idx].UpdatedAt = now
		results[i].Bug = latest[idx]
		dirty = true

		if !isResolvedStatus(prev) && isResolvedStatus(results[i].UpstreamState) {
			results[i].UnblockedIDs = findDependents(latest, latest[idx].ID)
		}
	}

	if dirty {
		if err := s.writeBugsLocked(latest); err != nil {
			return results, err
		}
	}
	return results, nil
}

func findDependents(bugs []TrackedBug, resolvedID string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, b := range bugs {
		for _, e := range b.Edges {
			if b.ID == resolvedID && (e.Relation == RelBlocks || e.Relation == RelPatchedBy) {
				if !seen[e.TargetID] {
					seen[e.TargetID] = true
					out = append(out, e.TargetID)
				}
			}
			if e.TargetID == resolvedID && (e.Relation == RelDependsOn || e.Relation == RelCausedBy) {
				if !seen[b.ID] {
					seen[b.ID] = true
					out = append(out, b.ID)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func (s *BugStore) readBugsLocked() ([]TrackedBug, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return []TrackedBug{}, nil
	}
	var bugs []TrackedBug
	if err := json.Unmarshal(data, &bugs); err != nil {
		return nil, fmt.Errorf("unmarshal bugs %s: %w", s.path, err)
	}
	return bugs, nil
}

func (s *BugStore) writeBugsLocked(bugs []TrackedBug) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create bugs directory %s: %w", dir, err)
	}
	if bugs == nil {
		bugs = []TrackedBug{}
	}
	data, err := json.MarshalIndent(bugs, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal bugs: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, "bugs-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp bugs file: %w", err)
	}
	tmpName := tmpFile.Name()

	// Enforce 0600 permissions so internal bug metadata stays user-only.
	if err := tmpFile.Chmod(0600); err != nil {
		return cleanupTempFile(tmpFile, tmpName, "chmod", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		return cleanupTempFile(tmpFile, tmpName, "write", err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanupErr := os.Remove(tmpName)
		if cleanupErr != nil && !os.IsNotExist(cleanupErr) {
			return fmt.Errorf("close %s: %w (cleanup: %v)", tmpName, err, cleanupErr)
		}
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		cleanupErr := os.Remove(tmpName)
		if cleanupErr != nil && !os.IsNotExist(cleanupErr) {
			return fmt.Errorf("rename to %s: %w (cleanup: %v)", s.path, err, cleanupErr)
		}
		return fmt.Errorf("rename to %s: %w", s.path, err)
	}
	return nil
}

func cleanupTempFile(f *os.File, name, op string, opErr error) error {
	closeErr := f.Close()
	cleanupErr := os.Remove(name)
	if cleanupErr != nil && !os.IsNotExist(cleanupErr) {
		return fmt.Errorf("%s %s: %w (close: %v, cleanup: %v)", op, name, opErr, closeErr, cleanupErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%s %s: %w (close: %v)", op, name, opErr, closeErr)
	}
	return fmt.Errorf("%s %s: %w", op, name, opErr)
}
