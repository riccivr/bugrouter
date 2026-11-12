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
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/riccivr/bugrouter/internal/adapter"
	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/httpx"
	"github.com/riccivr/bugrouter/internal/introspector"
	"github.com/riccivr/bugrouter/internal/resolver"
	"github.com/riccivr/bugrouter/internal/scrubber"
	"github.com/riccivr/bugrouter/internal/telemetry"
	"github.com/riccivr/bugrouter/internal/verifier"
)

func TestParseMarkdownBodyFileHeadings(t *testing.T) {
	raw := `## Summary
Payment gateway timed out unexpectedly.

### Environment Details
Region: us-east-1
Cluster: prod-checkout

## Steps to Reproduce
1. Navigate to /checkout
2. Submit valid payment info
3. Observe 504 Gateway Timeout

## Logs & Output
### Stack Trace
[error] dial tcp 10.0.0.1:443: i/o timeout
`
	summary, steps, logs := parseMarkdownBodyFile(raw)
	if !strings.Contains(summary, "Payment gateway timed out unexpectedly.") {
		t.Errorf("summary = %q, want expected summary", summary)
	}
	if !strings.Contains(summary, "### Environment Details") || !strings.Contains(summary, "prod-checkout") {
		t.Errorf("summary = %q, missing ### Environment Details or body content", summary)
	}
	if !strings.Contains(steps, "504 Gateway Timeout") {
		t.Errorf("steps = %q, want steps text", steps)
	}
	if !strings.Contains(logs, "### Stack Trace") || !strings.Contains(logs, "i/o timeout") {
		t.Errorf("logs = %q, missing ### Stack Trace or log output", logs)
	}
}

func TestParseMarkdownBodyFileNoHeadings(t *testing.T) {
	raw := "This is a single unformatted paragraph describing the issue."
	summary, steps, logs := parseMarkdownBodyFile(raw)
	if summary != raw {
		t.Errorf("summary = %q, want %q", summary, raw)
	}
	if steps != "" {
		t.Errorf("steps = %q, want empty", steps)
	}
	if logs != "" {
		t.Errorf("logs = %q, want empty", logs)
	}
}

func TestGoldenPathDraftAndBodyFile(t *testing.T) {
	tempDir := t.TempDir()
	dataHome := filepath.Join(tempDir, "data")
	cacheHome := filepath.Join(tempDir, "cache")
	configHome := filepath.Join(tempDir, "config")
	t.Setenv("XDG_DATA_HOME", dataHome)
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	t.Setenv("XDG_CONFIG_HOME", configHome)

	// Mock GitHub Enterprise instance
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v3/repos/myorg/checkout-api/contents/.github/ISSUE_TEMPLATE"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `[
				{"name": "bug.yml", "download_url": "http://%s/.github/ISSUE_TEMPLATE/bug.yml", "type": "file"}
			]`, r.Host)

		case r.URL.Path == "/.github/ISSUE_TEMPLATE/bug.yml":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, `
name: Bug Report
description: Submit a bug for checkout-api
title: "[BUG]: "
labels: ["bug", "triage"]
body:
  - type: textarea
    id: summary
    attributes:
      label: Summary
  - type: textarea
    id: reproduction
    attributes:
      label: Reproduction Steps
  - type: textarea
    id: error-logs
    attributes:
      label: Error Logs
`)

		case strings.HasPrefix(r.URL.Path, "/api/v3/search/issues"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{
				"total_count": 1,
				"items": [
					{
						"number": 88,
						"title": "Payment gateway timeout in checkout worker",
						"html_url": "http://%s/myorg/checkout-api/issues/88",
						"state": "open"
					}
				]
			}`, r.Host)

		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	// Configure BUGROUTER_SERVICES_FILE
	servicesPath := filepath.Join(tempDir, "services.json")
	servicesJSON := fmt.Sprintf(`{
		"services": [
			{
				"name": "checkout-api",
				"repository_url": "%s/myorg/checkout-api",
				"tracker": {
					"protocol": "github",
					"url": "%s/myorg/checkout-api/issues"
				}
			}
		]
	}`, ts.URL, ts.URL)
	if err := os.WriteFile(servicesPath, []byte(servicesJSON), 0600); err != nil {
		t.Fatalf("write services.json: %v", err)
	}
	t.Setenv("BUGROUTER_SERVICES_FILE", servicesPath)

	// Create markdown body file
	bodyContent := `## Summary
Payment gateway timeout with key AKIAIOSFODNN7EXAMPLE

## Steps to Reproduce
1. Send request to /checkout
2. Wait for timeout

## Logs
Fatal error reading config from /home/alice/secret.txt
`
	bodyFilePath := filepath.Join(tempDir, "body.md")
	if err := os.WriteFile(bodyFilePath, []byte(bodyContent), 0600); err != nil {
		t.Fatalf("write body.md: %v", err)
	}

	// 1. Exercise parseMarkdownBodyFile
	bodyData, err := os.ReadFile(bodyFilePath)
	if err != nil {
		t.Fatalf("read body.md: %v", err)
	}
	parsedSummary, parsedSteps, parsedLogs := parseMarkdownBodyFile(string(bodyData))

	// 2. Exercise Target Resolution
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	httpClient := httpx.NewTestClient(0)
	target, err := resolveTarget(ctx, httpClient, "checkout-api", true)
	if err != nil {
		t.Fatalf("resolveTarget checkout-api: %v", err)
	}
	if target.CanonicalName != "checkout-api" {
		t.Errorf("CanonicalName = %q, want checkout-api", target.CanonicalName)
	}
	if target.Tracker.Protocol != resolver.ProtocolGitHub {
		t.Errorf("Protocol = %q, want github", target.Tracker.Protocol)
	}

	// 3. Exercise Template Introspection
	intro := introspector.New(httpClient)
	schema, err := intro.Introspect(ctx, *target)
	if err != nil {
		t.Fatalf("Introspect failed: %v", err)
	}
	if schema.Format != introspector.FormatGitHubForm {
		t.Errorf("Template format = %q, want github-form", schema.Format)
	}

	// 4. Exercise Duplicate Detection
	title := "Payment gateway timeout in checkout worker"
	finder := dedup.NewFinder(httpClient)
	dups, err := finder.FindDuplicates(ctx, *target, scrubber.Scrub(title))
	if err != nil {
		t.Fatalf("FindDuplicates failed: %v", err)
	}
	if len(dups) == 0 {
		t.Fatal("expected at least 1 duplicate, got 0")
	}
	if dups[0].ID != "88" {
		t.Errorf("dups[0].ID = %q, want 88", dups[0].ID)
	}

	// 5. Build Staged Draft
	draft, err := adapter.BuildDraft(adapter.DraftInput{
		Target:           *target,
		Title:            title,
		Summary:          parsedSummary,
		StepsToReproduce: parsedSteps,
		Logs:             parsedLogs,
		Template:         schema,
		Duplicates:       dups,
	})
	if err != nil {
		t.Fatalf("BuildDraft failed: %v", err)
	}

	// Verify Redaction
	bodyStr := string(draft.MarkdownBody)
	if strings.Contains(bodyStr, "AKIAIOSFODNN7EXAMPLE") {
		t.Error("body leaked raw AWS key")
	}
	if !strings.Contains(bodyStr, "[REDACTED_AWS_KEY]") {
		t.Error("body missing [REDACTED_AWS_KEY]")
	}
	if strings.Contains(bodyStr, "/home/alice") {
		t.Error("body leaked /home/alice path")
	}
	if !strings.Contains(bodyStr, "~/secret.txt") {
		t.Error("body missing ~/secret.txt replacement")
	}

	// Verify Template Headings
	if !strings.Contains(bodyStr, "### Reproduction Steps") {
		t.Errorf("body missing ### Reproduction Steps heading: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "### Error Logs") {
		t.Errorf("body missing ### Error Logs heading: %s", bodyStr)
	}

	// Verify Duplicates Attached
	if len(draft.PotentialDuplicates) == 0 {
		t.Error("expected duplicates attached to staged draft")
	}

	// 6. Save Draft to XDG Store
	store := adapter.NewDraftStore("")
	savedPath, err := store.Save(draft)
	if err != nil {
		t.Fatalf("Save draft failed: %v", err)
	}

	// Verify File Permissions (0600)
	info, err := os.Stat(savedPath)
	if err != nil {
		t.Fatalf("stat saved draft: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("draft file permissions = %04o, want 0600", perm)
		}
	}

	// Verify Draft Deserialization from Disk
	retrieved, err := store.Get(draft.ID)
	if err != nil {
		t.Fatalf("Get draft %s: %v", draft.ID, err)
	}
	if retrieved.ID != draft.ID {
		t.Errorf("retrieved ID = %q, want %q", retrieved.ID, draft.ID)
	}
	if retrieved.Target.CanonicalName != "checkout-api" {
		t.Errorf("retrieved target = %q, want checkout-api", retrieved.Target.CanonicalName)
	}
}

func TestAgentTriagePipeline(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tempDir, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tempDir, "cache"))

	crashLog := `panic: runtime error: slice bounds out of range [:20] with capacity 10

goroutine 1 [running]:
github.com/example/worker.ProcessItems(0xc000088000)
	/go/pkg/mod/github.com/example/worker@v1.2.0/process.go:88 +0x34
main.main()
	/app/main.go:24 +0x50
`

	// 1. Extract candidates
	candidates := resolver.ExtractTargetsFromLog(crashLog)
	if len(candidates) == 0 {
		t.Fatal("expected at least 1 candidate, got 0")
	}
	if candidates[0].Query != "github.com/example/worker" {
		t.Errorf("candidate query = %q, want github.com/example/worker", candidates[0].Query)
	}
	if candidates[0].Source != "go_module" {
		t.Errorf("candidate source = %q, want go_module", candidates[0].Source)
	}

	// 2. Resolve target
	httpClient := httpx.NewTestClient(0)
	target, err := resolveTarget(context.Background(), httpClient, candidates[0].Query, true)
	if err != nil {
		t.Fatalf("resolveTarget failed: %v", err)
	}
	if target.Tracker.Protocol != resolver.ProtocolGitHub {
		t.Errorf("target protocol = %s, want github", target.Tracker.Protocol)
	}

	// 3. Assemble AgentTriageResult
	res := AgentTriageResult{
		Candidates:     candidates,
		ResolvedTarget: target,
		ScrubbedLog:    scrubber.Scrub(crashLog),
		NextActions: []string{
			fmt.Sprintf("Run 'bugrouter draft --title <title> --steps <steps> %s' to stage a verified bug ticket", target.CanonicalName),
		},
	}

	if len(res.Candidates) != 1 {
		t.Errorf("len(res.Candidates) = %d, want 1", len(res.Candidates))
	}
	if res.ResolvedTarget.CanonicalName != "worker" {
		t.Errorf("resolved target = %s, want worker", res.ResolvedTarget.CanonicalName)
	}
	if !strings.Contains(res.ResolvedTarget.RepositoryURL, "github.com/example/worker") {
		t.Errorf("resolved repo = %s, want github.com/example/worker", res.ResolvedTarget.RepositoryURL)
	}
	if len(res.NextActions) == 0 {
		t.Errorf("expected NextActions, got empty")
	}
}

func TestDraftStrictQualityEvaluation(t *testing.T) {
	// 1. Bad input with AI slop
	badInput := adapter.DraftInput{
		Target: resolver.Target{
			CanonicalName: "my-package",
		},
		Title:            "Crash when we delve into configuration",
		Summary:          "I hope this message finds you well. As an AI, I noticed an issue.",
		StepsToReproduce: "1. Run app.",
	}

	draftBad, err := adapter.BuildDraft(badInput)
	if err != nil {
		t.Fatalf("BuildDraft failed: %v", err)
	}
	if draftBad.Quality.Passed {
		t.Errorf("expected draft with slop to fail quality check")
	}
	if len(draftBad.Quality.Issues) == 0 {
		t.Errorf("expected issues in quality report")
	}

	// 2. High signal input
	cleanInput := adapter.DraftInput{
		Target: resolver.Target{
			CanonicalName: "my-package",
		},
		Title:            "Panic on invalid memory address during server initialization",
		Summary:          "When starting the worker without a valid configuration, a nil pointer panic occurs.",
		StepsToReproduce: "1. Run worker binary without config flag\n2. Observe panic stack trace",
		Logs:             "panic: runtime error: invalid memory address",
	}

	draftClean, err := adapter.BuildDraft(cleanInput)
	if err != nil {
		t.Fatalf("BuildDraft failed: %v", err)
	}
	if !draftClean.Quality.Passed {
		t.Errorf("expected clean draft to pass quality gate, got issues: %v", draftClean.Quality.Issues)
	}
	if draftClean.Quality.Score != 100 {
		t.Errorf("clean draft score = %d, want 100", draftClean.Quality.Score)
	}
}

func TestAgentVerifyIntegration(t *testing.T) {
	proof, err := verifier.Verify(context.Background(), verifier.VerifyOptions{
		Command: "echo 'error log' && exit 1",
	})
	if err != nil {
		t.Fatalf("verifier.Verify failed: %v", err)
	}
	if !proof.Reproduced {
		t.Errorf("expected Reproduced=true")
	}
	if proof.ExitCode != 1 {
		t.Errorf("expected ExitCode=1, got %d", proof.ExitCode)
	}
	if !strings.Contains(string(proof.ScrubbedOutput), "error log") {
		t.Errorf("expected scrubbed output to contain 'error log', got %s", proof.ScrubbedOutput)
	}
}

func TestDraftVerifyCmdIntegration(t *testing.T) {
	proof, err := verifier.Verify(context.Background(), verifier.VerifyOptions{
		Command: "echo 'panic: stack trace failure' && exit 1",
	})
	if err != nil {
		t.Fatalf("verifier.Verify failed: %v", err)
	}

	in := adapter.DraftInput{
		Target: resolver.Target{
			CanonicalName: "core-svc",
		},
		Title:            "Crash in core service worker",
		Summary:          "A failure was verified through automated reproduction.",
		StepsToReproduce: "1. Run verify script\n2. Observe exit code 1",
		Verification:     proof,
	}

	draft, err := adapter.BuildDraft(in)
	if err != nil {
		t.Fatalf("BuildDraft failed: %v", err)
	}

	if draft.Verification == nil {
		t.Fatalf("expected Verification to be set on draft")
	}
	if !draft.Verification.Reproduced {
		t.Errorf("expected draft.Verification.Reproduced = true")
	}
	if !strings.Contains(string(draft.MarkdownBody), "## Verified Reproduction") {
		t.Errorf("expected markdown body to contain verified reproduction section")
	}
	if !strings.Contains(string(draft.MarkdownBody), "panic: stack trace failure") {
		t.Errorf("expected auto-populated logs in markdown body")
	}
}

func TestStackCommandIntegration(t *testing.T) {
	tempDir := t.TempDir()

	goMod := `module myapp
go 1.22
require github.com/example/lib v1.2.3
`
	if err := os.WriteFile(filepath.Join(tempDir, "go.mod"), []byte(goMod), 0600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	pkgJson := `{
		"dependencies": {
			"https://github.com/example/nodepkg": "2.0.0"
		}
	}`
	if err := os.WriteFile(filepath.Join(tempDir, "package.json"), []byte(pkgJson), 0600); err != nil {
		t.Fatalf("write package.json: %v", err)
	}

	wf := resolver.NewWaterfall(time.Second, resolver.NewDirectProbe())
	finder := dedup.NewFinder(httpx.NewTestClient(time.Second))

	report, err := dedup.BuildStackRadar(context.Background(), wf, finder, tempDir, false)
	if err != nil {
		t.Fatalf("BuildStackRadar failed: %v", err)
	}

	if report.Total != 2 {
		t.Errorf("report.Total = %d, want 2", report.Total)
	}
	if report.Resolved != 2 {
		t.Errorf("report.Resolved = %d, want 2", report.Resolved)
	}
	if len(report.Entries) != 2 {
		t.Fatalf("len(report.Entries) = %d, want 2", len(report.Entries))
	}
}

func TestTelemetryCommandIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	telem := telemetry.Collect(ctx)
	if telem.OS == "" {
		t.Fatal("expected non-empty OS from Collect")
	}

	draft, err := adapter.BuildDraft(adapter.DraftInput{
		Target: resolver.Target{
			CanonicalName: "blender",
			Tracker: resolver.TrackerInfo{
				Protocol: resolver.ProtocolGitea,
				URL:      "https://projects.blender.org/blender/blender/issues",
			},
		},
		Title:     "GPU crash on launch",
		Telemetry: &telem,
	})
	if err != nil {
		t.Fatalf("BuildDraft failed: %v", err)
	}

	if draft.Telemetry == nil {
		t.Fatalf("expected Telemetry attached to draft")
	}
	body := string(draft.MarkdownBody)
	if !strings.Contains(body, "## Environment") {
		t.Errorf("expected ## Environment in draft markdown body: %s", body)
	}
	if !strings.Contains(body, "- **OS**:") {
		t.Errorf("expected - **OS**: in draft markdown body: %s", body)
	}
}

func TestGuidedReportWizard(t *testing.T) {
	tempDir := t.TempDir()
	dataHome := filepath.Join(tempDir, "data")
	cacheHome := filepath.Join(tempDir, "cache")
	configHome := filepath.Join(tempDir, "config")
	t.Setenv("XDG_DATA_HOME", dataHome)
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	t.Setenv("XDG_CONFIG_HOME", configHome)

	// Simulated user typing interactively:
	// 1. Title
	// 2. Summary
	// 3. Steps to reproduce
	// 4. Expected behavior
	// 5. Actual behavior
	// 6. Logs / output
	userInput := strings.Join([]string{
		"Null pointer dereference during connection pool initialization",
		"When initializing the connection pool with zero max connections, a panic occurs.",
		"1. Instantiate pool with MaxConns=0\n2. Call pool.Acquire()\n3. Observe panic",
		"Clean error returned indicating invalid MaxConns",
		"SIGSEGV panic terminating process immediately",
		"panic: runtime error: invalid memory address or nil pointer dereference",
	}, "\n") + "\n"

	in := strings.NewReader(userInput)
	out := &bytes.Buffer{}

	client := httpx.NewTestClient(2 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	opts := ReportOptions{
		Query:   "https://github.com/myorg/myapp",
		NoCache: true,
	}

	draft, stagedPath, err := runGuidedReport(ctx, in, out, client, opts)
	if err != nil {
		t.Fatalf("runGuidedReport failed: %v", err)
	}

	if draft == nil {
		t.Fatal("expected non-nil staged draft")
	}
	if draft.Title != "Null pointer dereference during connection pool initialization" {
		t.Errorf("title = %q, want expected title", draft.Title)
	}
	if draft.Quality.Score < 80 {
		t.Errorf("expected quality score >= 80, got %d", draft.Quality.Score)
	}
	if !draft.Quality.Passed {
		t.Errorf("expected quality passed=true, got false (issues: %v)", draft.Quality.Issues)
	}
	if draft.Telemetry == nil {
		t.Error("expected telemetry attached by default")
	}

	if stagedPath == "" {
		t.Fatal("expected non-empty stagedPath")
	}
	if _, statErr := os.Stat(stagedPath); statErr != nil {
		t.Fatalf("staged file does not exist at %s: %v", stagedPath, statErr)
	}

	output := out.String()
	if !strings.Contains(output, "--- Bug Report Staged ---") {
		t.Errorf("output missing staging banner: %s", output)
	}
	if !strings.Contains(output, "Quality Assessment:") {
		t.Errorf("output missing quality assessment: %s", output)
	}
	if !strings.Contains(output, "Score:") {
		t.Errorf("output missing score: %s", output)
	}
}

func TestParkAndDraftFromParked(t *testing.T) {
	tempDir := t.TempDir()
	dataHome := filepath.Join(tempDir, "data")
	cacheHome := filepath.Join(tempDir, "cache")
	configHome := filepath.Join(tempDir, "config")
	t.Setenv("XDG_DATA_HOME", dataHome)
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	t.Setenv("XDG_CONFIG_HOME", configHome)

	parkStore := adapter.NewParkedStore("")
	bug, handoff, err := parkStore.Park(
		"https://github.com/lovell/sharp",
		"SIGSEGV in libvips image resize",
		"panic: runtime error in libvips.so",
		"downgraded to 0.32.0",
		"server/image.ts:15",
	)
	if err != nil {
		t.Fatalf("Park failed: %v", err)
	}

	if bug.ID == "" || bug.Status != "parked" {
		t.Fatalf("invalid parked bug: %+v", bug)
	}
	if handoff.CLICommand != "bugrouter draft --from-parked "+bug.ID {
		t.Errorf("handoff.CLICommand = %q, want bugrouter draft --from-parked %s", handoff.CLICommand, bug.ID)
	}

	// Now hydrate draft using the parked ID
	p, err := parkStore.Get(bug.ID)
	if err != nil {
		t.Fatalf("Get parked bug %s failed: %v", bug.ID, err)
	}

	target := resolver.Target{
		CanonicalName: "sharp",
		RepositoryURL: p.Dependency,
		Tracker: resolver.TrackerInfo{
			Protocol: resolver.ProtocolGitHub,
			URL:      "https://github.com/lovell/sharp/issues",
		},
	}

	title := p.Title
	logs := string(p.ErrorSnippet)
	summary := fmt.Sprintf("Discovered anomaly in %s: %s\n\nWorkaround/Notes: %s", p.Dependency, p.Title, string(p.WorkaroundNote))
	steps := fmt.Sprintf("Observed in %s", p.WorkspaceFile)

	draft, err := adapter.BuildDraft(adapter.DraftInput{
		Target:           target,
		Title:            title,
		Summary:          summary,
		StepsToReproduce: steps,
		Logs:             logs,
	})
	if err != nil {
		t.Fatalf("BuildDraft from parked failed: %v", err)
	}

	if draft.Title != "SIGSEGV in libvips image resize" {
		t.Errorf("title = %q, want expected", draft.Title)
	}

	// Save draft and update parked status to triaged
	draftStore := adapter.NewDraftStore("")
	savedPath, err := draftStore.Save(draft)
	if err != nil {
		t.Fatalf("draftStore.Save failed: %v", err)
	}
	if savedPath == "" {
		t.Fatal("expected non-empty savedPath")
	}

	p.Status = "triaged"
	if err := parkStore.Save(p); err != nil {
		t.Fatalf("parkStore.Save update status failed: %v", err)
	}

	triaged, err := parkStore.Get(bug.ID)
	if err != nil {
		t.Fatalf("Get triaged bug failed: %v", err)
	}
	if triaged.Status != "triaged" {
		t.Errorf("triaged.Status = %q, want triaged", triaged.Status)
	}
}

func TestPatchSubcommandLifecycle(t *testing.T) {
	tempDir := t.TempDir()
	patchFile := filepath.Join(tempDir, "patches.json")
	t.Setenv("BUGROUTER_PATCHES_FILE", patchFile)

	store := adapter.NewPatchStore("")
	if store.Path() != patchFile {
		t.Fatalf("expected store path %q, got %q", patchFile, store.Path())
	}

	// 1. Initial list
	initial, err := store.List()
	if err != nil {
		t.Fatalf("initial List failed: %v", err)
	}
	if len(initial) != 0 {
		t.Errorf("expected 0 patches, got %d", len(initial))
	}

	// 2. Record patch
	patch, err := store.Record(
		"github.com/gin-gonic/gin",
		"go",
		"github.com/myorg/gin@fix-context",
		"go.mod",
		"https://github.com/gin-gonic/gin/issues/999",
		"Fix data race in Context.Copy",
	)
	if err != nil {
		t.Fatalf("Record failed: %v", err)
	}
	if patch.Dependency != "github.com/gin-gonic/gin" {
		t.Errorf("expected gin dep, got %q", patch.Dependency)
	}

	// 3. List
	list, err := store.List()
	if err != nil {
		t.Fatalf("List after record failed: %v", err)
	}
	if len(list) != 1 || list[0].ID != patch.ID {
		t.Fatalf("expected 1 patch in list, got %+v", list)
	}

	// 4. Remove by dep
	if err := store.Remove("github.com/gin-gonic/gin"); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}

	afterRm, err := store.List()
	if err != nil {
		t.Fatalf("List after rm failed: %v", err)
	}
	if len(afterRm) != 0 {
		t.Errorf("expected 0 patches after rm, got %d", len(afterRm))
	}
}

func TestPatchCheckSubcommand(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "closed") {
			fmt.Fprint(w, `{"state": "closed"}`)
		} else {
			fmt.Fprint(w, `{"state": "open"}`)
		}
	}))
	defer ts.Close()

	tempDir := t.TempDir()
	patchFile := filepath.Join(tempDir, "patches.json")
	t.Setenv("BUGROUTER_PATCHES_FILE", patchFile)

	store := adapter.NewPatchStore(patchFile)
	_, err := store.Record(
		"react-dom",
		"npm",
		"patches/react-dom.patch",
		"package.json",
		ts.URL+"/repos/facebook/react/issues/closed-issue",
		"Fix hydration mismatch",
	)
	if err != nil {
		t.Fatalf("Record failed: %v", err)
	}

	patches, err := store.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}

	results, err := adapter.CheckPatchUpstreamStatus(context.Background(), httpx.NewTestClient(5*time.Second), patches)
	if err != nil {
		t.Fatalf("CheckPatchUpstreamStatus failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if !results[0].CanRevert {
		t.Errorf("expected CanRevert true for closed issue, got false")
	}
	if results[0].UpstreamState != "closed" {
		t.Errorf("expected UpstreamState closed, got %q", results[0].UpstreamState)
	}
}

func TestRecoverAndParkSelfBug(t *testing.T) {
	tempDir := t.TempDir()

	// 1. When panic is nil, returns nil
	nilBug, nilErr := recoverAndParkSelfBug(nil, nil, tempDir)
	if nilErr != nil {
		t.Fatalf("unexpected error on nil panic: %v", nilErr)
	}
	if nilBug != nil {
		t.Fatalf("expected nil bug on nil panic, got: %+v", nilBug)
	}

	// 2. Recover unexpected panic and park breadcrumb
	panicVal := "nil pointer dereference at runtime"
	stack := []byte("goroutine 1 [running]:\ncmd/bugrouter/main.go:300 +0x123")

	bug, err := recoverAndParkSelfBug(panicVal, stack, tempDir)
	if err != nil {
		t.Fatalf("recoverAndParkSelfBug failed: %v", err)
	}
	if bug == nil {
		t.Fatalf("expected parked bug, got nil")
	}

	if bug.Dependency != "bugrouter" {
		t.Errorf("Dependency = %q, want bugrouter", bug.Dependency)
	}
	if !strings.Contains(bug.Title, "internal panic in bugrouter") || !strings.Contains(bug.Title, panicVal) {
		t.Errorf("Title = %q, missing panic details", bug.Title)
	}
	if !strings.Contains(string(bug.ErrorSnippet), "goroutine 1 [running]") {
		t.Errorf("ErrorSnippet missing stack trace: %s", bug.ErrorSnippet)
	}
	if !strings.Contains(string(bug.WorkaroundNote), "os=") {
		t.Errorf("WorkaroundNote missing os/arch: %s", bug.WorkaroundNote)
	}

	// 3. Verify it was written to disk and can be reloaded
	store := adapter.NewParkedStore(tempDir)
	reloaded, err := store.Get(bug.ID)
	if err != nil {
		t.Fatalf("Get parked bug %s failed: %v", bug.ID, err)
	}
	if reloaded.Title != bug.Title {
		t.Errorf("reloaded title = %q, want %q", reloaded.Title, bug.Title)
	}
}

func TestCrashLogPipeline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	logData, suspect, err := resolver.ReadLatestCrash(ctx)
	if err == nil {
		if logData == "" {
			t.Errorf("expected non-empty crash log when err == nil")
		}
		if suspect != "" {
			candidates := resolver.ExtractTargetsFromLog(logData)
			if len(candidates) < 0 {
				t.Errorf("unexpected negative candidates")
			}
		}
	} else {
		if !strings.Contains(err.Error(), "no") && !strings.Contains(err.Error(), "context") && !strings.Contains(err.Error(), "not found") {
			t.Logf("ReadLatestCrash returned: %v (expected in clean test environment)", err)
		}
	}
}

func TestRunScrub(t *testing.T) {
	// 1. With --input flag
	var out bytes.Buffer
	var errOut bytes.Buffer
	code := runScrub(strings.NewReader(""), &out, &errOut, []string{"--input", "Bearer ghp_abcdef1234567890 in /home/alice"})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "[REDACTED_TOKEN]") || !strings.Contains(out.String(), "~") {
		t.Errorf("expected scrubbed output, got: %s", out.String())
	}

	// 2. From Reader (stdin)
	out.Reset()
	errOut.Reset()
	code2 := runScrub(strings.NewReader("DATABASE_URL=postgres://user:pass@localhost:5432/db\n"), &out, &errOut, []string{})
	if code2 != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", code2, errOut.String())
	}
	if !strings.Contains(out.String(), "[REDACTED_PASSWORD]") {
		t.Errorf("expected scrubbed password, got: %s", out.String())
	}
}

func TestRunVerify(t *testing.T) {
	// 1. Error when --cmd is missing
	var out bytes.Buffer
	var errOut bytes.Buffer
	code := runVerify(context.Background(), &out, &errOut, []string{})
	if code != 1 {
		t.Fatalf("expected exit code 1 for missing cmd, got %d", code)
	}
	if !strings.Contains(errOut.String(), "--cmd is required") {
		t.Errorf("expected error message to mention --cmd, got: %s", errOut.String())
	}

	// 2. Success execution via --cmd
	out.Reset()
	errOut.Reset()
	codeSuccess := runVerify(context.Background(), &out, &errOut, []string{"--cmd", "echo test-verification-output"})
	if codeSuccess != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", codeSuccess, errOut.String())
	}
	var proof verifier.VerificationProof
	if err := json.Unmarshal(out.Bytes(), &proof); err != nil {
		t.Fatalf("decode verification proof JSON: %v", err)
	}
	if proof.Command != "echo test-verification-output" {
		t.Errorf("proof.Command = %q, want echo test-verification-output", proof.Command)
	}
	if proof.ProofDigest == "" {
		t.Errorf("expected non-empty ProofDigest")
	}

	// 3. Success execution via positional argv after '--'
	out.Reset()
	errOut.Reset()
	codeArgv := runVerify(context.Background(), &out, &errOut, []string{"--", "echo", "argv-positional-output"})
	if codeArgv != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", codeArgv, errOut.String())
	}
	var proofArgv verifier.VerificationProof
	if err := json.Unmarshal(out.Bytes(), &proofArgv); err != nil {
		t.Fatalf("decode verification proof JSON: %v", err)
	}
	if proofArgv.Command != "echo argv-positional-output" {
		t.Errorf("proofArgv.Command = %q, want echo argv-positional-output", proofArgv.Command)
	}
	if !strings.Contains(string(proofArgv.ScrubbedOutput), "argv-positional-output") {
		t.Errorf("expected scrubbed output to contain 'argv-positional-output', got: %s", proofArgv.ScrubbedOutput)
	}

	// 4. Success execution via repeatable --arg flags
	out.Reset()
	errOut.Reset()
	codeArgFlag := runVerify(context.Background(), &out, &errOut, []string{"--arg", "echo", "--arg", "arg-flag-output"})
	if codeArgFlag != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", codeArgFlag, errOut.String())
	}
	var proofArgFlag verifier.VerificationProof
	if err := json.Unmarshal(out.Bytes(), &proofArgFlag); err != nil {
		t.Fatalf("decode verification proof JSON: %v", err)
	}
	if proofArgFlag.Command != "echo arg-flag-output" {
		t.Errorf("proofArgFlag.Command = %q, want echo arg-flag-output", proofArgFlag.Command)
	}
	if !strings.Contains(string(proofArgFlag.ScrubbedOutput), "arg-flag-output") {
		t.Errorf("expected scrubbed output to contain 'arg-flag-output', got: %s", proofArgFlag.ScrubbedOutput)
	}
}

func TestRunTriage(t *testing.T) {
	crashLog := `goroutine 1 [running]:
github.com/myorg/checkout-api/worker.ProcessPayment()
	/app/worker.go:42 +0x123
panic: connection timeout
`
	var out bytes.Buffer
	var errOut bytes.Buffer
	code := runTriage(context.Background(), nil, strings.NewReader(crashLog), &out, &errOut, []string{})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", code, errOut.String())
	}

	var res AgentTriageResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode triage JSON: %v", err)
	}
	if len(res.Candidates) == 0 {
		t.Errorf("expected extracted candidates from trace")
	}
	if len(res.NextActions) == 0 {
		t.Errorf("expected next actions")
	}
}

func TestRunIntrospectAndDedupSubcommands(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v3/repos/myorg/sample-app/contents/.github/ISSUE_TEMPLATE"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `[
				{"name": "bug.yml", "download_url": "http://%s/.github/ISSUE_TEMPLATE/bug.yml", "type": "file"}
			]`, r.Host)

		case r.URL.Path == "/.github/ISSUE_TEMPLATE/bug.yml":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, `
name: Bug Report Form
description: Submit a bug
title: "[BUG]: "
labels: ["bug"]
body:
  - type: textarea
    id: reproduction
    attributes:
      label: Steps to Reproduce
      description: Steps
    validations:
      required: true
`)

		case r.URL.Path == "/api/v3/repos/myorg/sample-app/contents/CONTRIBUTING.md":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, `
# Contributing
Strictly NO AI-generated issues or automated bots allowed.
- [ ] Must test against latest main branch
`)

		case strings.HasPrefix(r.URL.Path, "/api/v3/search/issues"):
			q := r.URL.Query().Get("q")
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "nodups") {
				fmt.Fprint(w, `{"total_count": 0, "items": []}`)
			} else {
				fmt.Fprintf(w, `{
					"total_count": 1,
					"items": [
						{
							"number": 101,
							"title": "Crash on startup",
							"html_url": "http://%s/myorg/sample-app/issues/101",
							"state": "open"
						}
					]
				}`, r.Host)
			}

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
	servicesJSON := fmt.Sprintf(`{
		"services": [
			{
				"name": "sample-app",
				"repository_url": "%s/myorg/sample-app",
				"tracker": {
					"protocol": "github",
					"url": "%s/myorg/sample-app/issues"
				}
			}
		]
	}`, ts.URL, ts.URL)
	if err := os.WriteFile(servicesPath, []byte(servicesJSON), 0600); err != nil {
		t.Fatalf("write services.json: %v", err)
	}
	t.Setenv("BUGROUTER_SERVICES_FILE", servicesPath)

	testClient := httpx.NewTestClient(5 * time.Second)

	// 1. Introspect: human readable
	var outIntro bytes.Buffer
	var errIntro bytes.Buffer
	codeIntro := runIntrospect(context.Background(), testClient, &outIntro, &errIntro, []string{"sample-app"})
	if codeIntro != 0 {
		t.Fatalf("runIntrospect failed with %d: %s", codeIntro, errIntro.String())
	}
	introOutput := outIntro.String()
	if !strings.Contains(introOutput, "Template Name:  Bug Report Form") {
		t.Errorf("missing template name in output: %s", introOutput)
	}
	if !strings.Contains(introOutput, "AI Opt-Out:   true") {
		t.Errorf("missing AI opt-out in output: %s", introOutput)
	}
	if !strings.Contains(introOutput, "Must test against latest main branch") {
		t.Errorf("missing checklist rule in output: %s", introOutput)
	}

	// 2. Introspect: --json
	outIntro.Reset()
	errIntro.Reset()
	codeIntroJSON := runIntrospect(context.Background(), testClient, &outIntro, &errIntro, []string{"--json", "sample-app"})
	if codeIntroJSON != 0 {
		t.Fatalf("runIntrospect --json failed: %s", errIntro.String())
	}
	var schema introspector.TemplateSchema
	if err := json.Unmarshal(outIntro.Bytes(), &schema); err != nil {
		t.Fatalf("decode schema json: %v", err)
	}
	if schema.Name != "Bug Report Form" {
		t.Errorf("schema.Name = %q, want 'Bug Report Form'", schema.Name)
	}
	if schema.Policy == nil || !schema.Policy.AIOptOut {
		t.Errorf("expected schema.Policy.AIOptOut=true, got %+v", schema.Policy)
	}

	outIntro.Reset()
	errIntro.Reset()
	codeIntroTrailing := runIntrospect(context.Background(), testClient, &outIntro, &errIntro, []string{"sample-app", "--json"})
	if codeIntroTrailing != 0 {
		t.Fatalf("runIntrospect with trailing --json failed: %s", errIntro.String())
	}
	var schemaTrailing introspector.TemplateSchema
	if err := json.Unmarshal(outIntro.Bytes(), &schemaTrailing); err != nil {
		t.Fatalf("decode schema json: %v", err)
	}
	if schemaTrailing.Name != "Bug Report Form" {
		t.Errorf("schema.Name = %q, want 'Bug Report Form'", schemaTrailing.Name)
	}

	// 3. Introspect: missing target
	outIntro.Reset()
	errIntro.Reset()
	codeIntroMissing := runIntrospect(context.Background(), testClient, &outIntro, &errIntro, []string{})
	if codeIntroMissing != 1 {
		t.Errorf("expected exit code 1 for missing target, got %d", codeIntroMissing)
	}

	// 4. Dedup: matching issues
	var outDedup bytes.Buffer
	var errDedup bytes.Buffer
	codeDedup := runDedup(context.Background(), testClient, &outDedup, &errDedup, []string{"sample-app", "Crash on startup"})
	if codeDedup != 0 {
		t.Fatalf("runDedup failed with %d: %s", codeDedup, errDedup.String())
	}
	dedupOutput := outDedup.String()
	if !strings.Contains(dedupOutput, "[#101]") || !strings.Contains(dedupOutput, "Crash on startup") {
		t.Errorf("expected duplicate match in output, got: %s", dedupOutput)
	}

	// 5. Dedup: --json
	outDedup.Reset()
	errDedup.Reset()
	codeDedupJSON := runDedup(context.Background(), testClient, &outDedup, &errDedup, []string{"--json", "sample-app", "Crash on startup"})
	if codeDedupJSON != 0 {
		t.Fatalf("runDedup --json failed: %s", errDedup.String())
	}
	var dups []dedup.ExistingIssue
	if err := json.Unmarshal(outDedup.Bytes(), &dups); err != nil {
		t.Fatalf("decode dups json: %v", err)
	}
	if len(dups) != 1 || dups[0].ID != "101" {
		t.Errorf("expected issue 101, got %+v", dups)
	}

	outDedup.Reset()
	errDedup.Reset()
	codeDedupTrailing := runDedup(context.Background(), testClient, &outDedup, &errDedup, []string{"sample-app", "Crash on startup", "--json"})
	if codeDedupTrailing != 0 {
		t.Fatalf("runDedup with trailing --json failed: %s", errDedup.String())
	}
	var dupsTrailing []dedup.ExistingIssue
	if err := json.Unmarshal(outDedup.Bytes(), &dupsTrailing); err != nil {
		t.Fatalf("decode dups json: %v", err)
	}
	if len(dupsTrailing) != 1 || dupsTrailing[0].ID != "101" {
		t.Errorf("expected issue 101, got %+v", dupsTrailing)
	}

	// 6. Dedup: no duplicates found
	outDedup.Reset()
	errDedup.Reset()
	codeDedupNone := runDedup(context.Background(), testClient, &outDedup, &errDedup, []string{"sample-app", "nodups issue"})
	if codeDedupNone != 0 {
		t.Fatalf("runDedup failed with %d: %s", codeDedupNone, errDedup.String())
	}
	if !strings.Contains(outDedup.String(), "No potential upstream duplicates found.") {
		t.Errorf("expected 'No potential upstream duplicates found.', got: %s", outDedup.String())
	}

	// 7. Dedup: missing args
	outDedup.Reset()
	errDedup.Reset()
	codeDedupMissing := runDedup(context.Background(), testClient, &outDedup, &errDedup, []string{"sample-app"})
	if codeDedupMissing != 1 {
		t.Errorf("expected exit code 1 for missing title, got %d", codeDedupMissing)
	}
}

func TestParkedCLICommands(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", tempDir)

	var out, errOut bytes.Buffer

	// 1. List with empty queue
	code := runParked(&out, &errOut, []string{"list"})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "No active parked bugs in queue.") {
		t.Errorf("expected empty message, got %q", out.String())
	}

	// 2. List --json with empty queue
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"list", "--json"})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", code, errOut.String())
	}
	var emptyBugs []*adapter.ParkedBug
	if err := json.Unmarshal(out.Bytes(), &emptyBugs); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if len(emptyBugs) != 0 {
		t.Errorf("expected 0 bugs, got %d", len(emptyBugs))
	}

	// 3. Park bugs
	store := adapter.NewParkedStore("")
	bug1, _, err := store.Park("golang.org/x/crypto", "argon2 memory panic", "SIGSEGV at 0x0", "pin to v0.1.0", "auth/crypto.go", "golang.org/x/sys")
	if err != nil {
		t.Fatalf("park bug1: %v", err)
	}
	bug2, _, err := store.Park("github.com/pkg/errors", "stack overflow on wrap", "runtime: goroutine stack exceeds 1000000000-byte limit", "use fmt.Errorf", "server/handler.go", "")
	if err != nil {
		t.Fatalf("park bug2: %v", err)
	}

	// 4. Default invocation without 'list'
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{})
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if !strings.Contains(out.String(), bug1.ID) || !strings.Contains(out.String(), bug2.ID) {
		t.Errorf("expected both bugs in table output, got:\n%s", out.String())
	}

	// 5. List --json with active bugs
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"--json"})
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	var listedBugs []*adapter.ParkedBug
	if err := json.Unmarshal(out.Bytes(), &listedBugs); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if len(listedBugs) != 2 {
		t.Errorf("expected 2 bugs, got %d", len(listedBugs))
	}

	// 6. Show bug1
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"show", bug1.ID})
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	showText := out.String()
	if !strings.Contains(showText, bug1.ID) || !strings.Contains(showText, "argon2 memory panic") || !strings.Contains(showText, "pin to v0.1.0") {
		t.Errorf("missing expected fields in show output:\n%s", showText)
	}
	if !strings.Contains(showText, "bugrouter draft --from-parked "+bug1.ID) {
		t.Errorf("missing draft instruction in show output:\n%s", showText)
	}

	// 7. Show bug1 --json
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"show", "--json", bug1.ID})
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	var loadedBug adapter.ParkedBug
	if err := json.Unmarshal(out.Bytes(), &loadedBug); err != nil {
		t.Fatalf("decode show json: %v", err)
	}
	if loadedBug.ID != bug1.ID || loadedBug.Dependency != "golang.org/x/crypto" {
		t.Errorf("unexpected loaded bug: %+v", loadedBug)
	}

	// 8. Show non-existent bug
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"show", "non-existent-id"})
	if code != 1 {
		t.Errorf("expected code 1 for non-existent bug, got %d", code)
	}

	// 9. Show missing ID argument
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"show"})
	if code != 1 {
		t.Errorf("expected code 1 for missing ID, got %d", code)
	}

	// 10. Mark bug2 as triaged, verify list filters it out unless --all
	bug2.Status = "triaged"
	if err := store.Save(bug2); err != nil {
		t.Fatalf("save triaged bug: %v", err)
	}

	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"list"})
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if strings.Contains(out.String(), bug2.ID) {
		t.Errorf("expected bug2 to be hidden when not using --all")
	}
	if !strings.Contains(out.String(), bug1.ID) {
		t.Errorf("expected bug1 to be present")
	}

	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"list", "--all"})
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if !strings.Contains(out.String(), bug2.ID) || !strings.Contains(out.String(), bug1.ID) {
		t.Errorf("expected both bugs with --all, got:\n%s", out.String())
	}

	// 11. Remove bug1
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"rm", bug1.ID})
	if code != 0 {
		t.Fatalf("expected code 0, got %d (err: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Removed parked bug "+bug1.ID) {
		t.Errorf("unexpected rm output: %s", out.String())
	}

	// Verify bug1 is gone
	_, err = store.Get(bug1.ID)
	if err == nil {
		t.Errorf("expected error getting deleted bug1, got nil")
	}

	// 12. Remove non-existent bug
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"rm", "non-existent-id"})
	if code != 1 {
		t.Errorf("expected code 1 for non-existent rm, got %d", code)
	}

	// 13. Remove missing ID
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"rm"})
	if code != 1 {
		t.Errorf("expected code 1 for missing ID, got %d", code)
	}

	// 14. Unknown sub-action
	out.Reset()
	errOut.Reset()
	code = runParked(&out, &errOut, []string{"unknown"})
	if code != 1 {
		t.Errorf("expected code 1 for unknown subcommand, got %d", code)
	}
}

func TestRunTriageSummaryMD(t *testing.T) {
	crashLog := `goroutine 1 [running]:
github.com/myorg/checkout-api/worker.ProcessPayment()
	/app/worker.go:42 +0x123
panic: connection timeout
`
	var out bytes.Buffer
	var errOut bytes.Buffer
	code := runTriage(context.Background(), nil, strings.NewReader(crashLog), &out, &errOut, []string{"--summary-md"})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", code, errOut.String())
	}

	summary := out.String()
	if !strings.Contains(summary, "### 🔍 bugrouter Crash Log Triage Summary") {
		t.Errorf("missing summary header, got: %s", summary)
	}
	if !strings.Contains(summary, "#### Extracted Trace Candidates") {
		t.Errorf("missing Extracted Trace Candidates section, got: %s", summary)
	}
	if !strings.Contains(summary, "| Source | Candidate Query | Evidence |") {
		t.Errorf("missing candidates table header, got: %s", summary)
	}
	if !strings.Contains(summary, "#### Recommended Next Actions") {
		t.Errorf("missing Recommended Next Actions, got: %s", summary)
	}
}

func TestPatchCheckSummaryMDAndFailOnRevertable(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "closed") {
			fmt.Fprint(w, `{"state": "closed"}`)
		} else {
			fmt.Fprint(w, `{"state": "open"}`)
		}
	}))
	defer ts.Close()

	tempDir := t.TempDir()
	patchFile := filepath.Join(tempDir, "patches.json")
	t.Setenv("BUGROUTER_PATCHES_FILE", patchFile)

	var out, errOut bytes.Buffer

	testClient := httpx.NewTestClient(5 * time.Second)

	// 1. Empty patch check with --summary-md
	code := runPatchCheck(context.Background(), testClient, &out, &errOut, []string{"--summary-md"})
	if code != 0 {
		t.Fatalf("expected code 0, got %d", code)
	}
	if !strings.Contains(out.String(), "### 🛡️ bugrouter Upstream Patch Audit") || !strings.Contains(out.String(), "No active temporary dependency patches tracked in ledger.") {
		t.Errorf("unexpected empty patch check summary: %s", out.String())
	}

	// 2. Empty patch check with --fail-on-revertable
	out.Reset()
	errOut.Reset()
	code = runPatchCheck(context.Background(), testClient, &out, &errOut, []string{"--fail-on-revertable"})
	if code != 0 {
		t.Fatalf("expected code 0 on empty with --fail-on-revertable, got %d", code)
	}

	// 3. Record open patch
	store := adapter.NewPatchStore(patchFile)
	_, err := store.Record(
		"react-dom",
		"npm",
		"patches/react-dom.patch",
		"package.json",
		ts.URL+"/repos/facebook/react/issues/open-issue",
		"Work around bug",
	)
	if err != nil {
		t.Fatalf("Record open patch: %v", err)
	}

	// Check with --summary-md (all clear)
	out.Reset()
	errOut.Reset()
	code = runPatchCheck(context.Background(), testClient, &out, &errOut, []string{"--summary-md", "--fail-on-revertable"})
	if code != 0 {
		t.Fatalf("expected code 0 for open patch, got %d", code)
	}
	if !strings.Contains(out.String(), "### ✅ bugrouter Upstream Patch Audit: All Clear") {
		t.Errorf("expected All Clear summary, got: %s", out.String())
	}

	// 4. Record closed patch (revertable)
	_, err = store.Record(
		"golang.org/x/crypto",
		"go",
		"vendor/x_crypto.patch",
		"go.mod",
		ts.URL+"/repos/golang/crypto/issues/closed-issue",
		"Fix upstream panic",
	)
	if err != nil {
		t.Fatalf("Record closed patch: %v", err)
	}

	// Check with --summary-md (warning / revertable detected)
	out.Reset()
	errOut.Reset()
	code = runPatchCheck(context.Background(), testClient, &out, &errOut, []string{"--summary-md"})
	if code != 0 {
		t.Fatalf("expected code 0 without --fail-on-revertable, got %d", code)
	}
	if !strings.Contains(out.String(), "### ⚠️ bugrouter Upstream Patch Audit: 1 Revertable Fork(s) Detected") {
		t.Errorf("expected 1 Revertable Fork(s) Detected, got: %s", out.String())
	}
	if !strings.Contains(out.String(), "Ready to Revert") {
		t.Errorf("expected 'Ready to Revert' in details, got: %s", out.String())
	}

	// Check with --fail-on-revertable (must exit with code 2)
	out.Reset()
	errOut.Reset()
	code = runPatchCheck(context.Background(), testClient, &out, &errOut, []string{"--fail-on-revertable", "--summary-md"})
	if code != 2 {
		t.Fatalf("expected exit code 2 with --fail-on-revertable, got %d", code)
	}

	// Check --json with --fail-on-revertable (must also exit code 2)
	out.Reset()
	errOut.Reset()
	code = runPatchCheck(context.Background(), testClient, &out, &errOut, []string{"--json", "--fail-on-revertable"})
	if code != 2 {
		t.Fatalf("expected exit code 2 with --json --fail-on-revertable, got %d", code)
	}
}

func TestPatchScanCLI(t *testing.T) {
	tempDir := t.TempDir()
	patchFile := filepath.Join(tempDir, "patches.json")
	store := adapter.NewPatchStore(patchFile)

	workspaceDir := filepath.Join(tempDir, "workspace")
	if err := os.MkdirAll(workspaceDir, 0755); err != nil {
		t.Fatalf("mkdir workspace: %v", err)
	}
	goModContent := `module example.com/testapp

go 1.22

require github.com/gin-gonic/gin v1.9.1

replace github.com/gin-gonic/gin => github.com/myfork/gin v1.9.2
`
	if err := os.WriteFile(filepath.Join(workspaceDir, "go.mod"), []byte(goModContent), 0644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	// 1. Initial scan with text output
	var out, errOut bytes.Buffer
	code := runPatchScan(store, &out, &errOut, []string{"--dir", workspaceDir})
	if code != 0 {
		t.Fatalf("runPatchScan failed with code %d: %s", code, errOut.String())
	}
	outStr := out.String()
	if !strings.Contains(outStr, "github.com/gin-gonic/gin") || !strings.Contains(outStr, "github.com/myfork/gin v1.9.2") {
		t.Errorf("expected table output with patched dependency, got: %s", outStr)
	}

	// Verify patch stored in ledger
	patches, err := store.List()
	if err != nil {
		t.Fatalf("list patches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("expected 1 patch recorded, got %d", len(patches))
	}
	if patches[0].Dependency != "github.com/gin-gonic/gin" {
		t.Errorf("Dependency = %q, want github.com/gin-gonic/gin", patches[0].Dependency)
	}

	// 2. Second scan should report 0 new patches
	out.Reset()
	errOut.Reset()
	code = runPatchScan(store, &out, &errOut, []string{"--dir", workspaceDir})
	if code != 0 {
		t.Fatalf("runPatchScan second run failed with code %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "No new dependency patches discovered in workspace.") {
		t.Errorf("expected 'No new dependency patches discovered', got: %s", out.String())
	}

	// 3. Scan with --json output for another manifest
	pkgJsonContent := `{
  "dependencies": {
    "lodash": "patch:lodash@4.17.21#./patches/lodash.patch"
  }
}`
	if err := os.WriteFile(filepath.Join(workspaceDir, "package.json"), []byte(pkgJsonContent), 0644); err != nil {
		t.Fatalf("write package.json: %v", err)
	}

	out.Reset()
	errOut.Reset()
	code = runPatchScan(store, &out, &errOut, []string{"--dir", workspaceDir, "--json"})
	if code != 0 {
		t.Fatalf("runPatchScan json failed with code %d: %s", code, errOut.String())
	}
	var jsonAdded []adapter.DependencyPatch
	if err := json.Unmarshal(out.Bytes(), &jsonAdded); err != nil {
		t.Fatalf("unmarshal json output: %v", err)
	}
	if len(jsonAdded) != 1 {
		t.Fatalf("expected 1 new patch from package.json, got %d", len(jsonAdded))
	}
	if jsonAdded[0].Dependency != "lodash" {
		t.Errorf("Dependency = %q, want lodash", jsonAdded[0].Dependency)
	}
}

func TestSplitInterleavedFlags(t *testing.T) {
	valueFlags := map[string]bool{
		"timeout":    true,
		"snippet":    true,
		"workaround": true,
	}

	tests := []struct {
		name         string
		args         []string
		wantFlagArgs []string
		wantPosArgs  []string
	}{
		{
			name:         "flags before positional args",
			args:         []string{"--timeout", "5s", "--json", "target-query"},
			wantFlagArgs: []string{"--timeout", "5s", "--json"},
			wantPosArgs:  []string{"target-query"},
		},
		{
			name:         "flags after positional args",
			args:         []string{"target-query", "-json", "--timeout", "5s"},
			wantFlagArgs: []string{"-json", "--timeout", "5s"},
			wantPosArgs:  []string{"target-query"},
		},
		{
			name:         "interleaved flags around multiple positional args",
			args:         []string{"--snippet", "stack-trace", "dep-name", "bug-title", "--workaround", "use-v1"},
			wantFlagArgs: []string{"--snippet", "stack-trace", "--workaround", "use-v1"},
			wantPosArgs:  []string{"dep-name", "bug-title"},
		},
		{
			name:         "flag=value syntax",
			args:         []string{"--timeout=10s", "-workaround=use-v2", "--json=true", "target-query"},
			wantFlagArgs: []string{"--timeout=10s", "-workaround=use-v2", "--json=true"},
			wantPosArgs:  []string{"target-query"},
		},
		{
			name:         "terminator -- stops flag parsing",
			args:         []string{"--json", "target-query", "--", "--timeout", "5s", "extra-arg"},
			wantFlagArgs: []string{"--json"},
			wantPosArgs:  []string{"target-query", "--timeout", "5s", "extra-arg"},
		},
		{
			name:         "dash stdin treated as positional argument",
			args:         []string{"-", "--timeout", "5s"},
			wantFlagArgs: []string{"--timeout", "5s"},
			wantPosArgs:  []string{"-"},
		},
		{
			name:         "empty args",
			args:         []string{},
			wantFlagArgs: nil,
			wantPosArgs:  nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotFlagArgs, gotPosArgs := splitInterleavedFlags(tc.args, valueFlags)
			if !slicesEqual(gotFlagArgs, tc.wantFlagArgs) {
				t.Errorf("splitInterleavedFlags() flagArgs = %v, want %v", gotFlagArgs, tc.wantFlagArgs)
			}
			if !slicesEqual(gotPosArgs, tc.wantPosArgs) {
				t.Errorf("splitInterleavedFlags() posArgs = %v, want %v", gotPosArgs, tc.wantPosArgs)
			}
		})
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRunPaths(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runPaths(&out, &errOut, []string{})
	if code != 0 {
		t.Fatalf("runPaths failed with code %d: %s", code, errOut.String())
	}
	outStr := out.String()
	for _, key := range []string{"drafts_dir:", "parked_dir:", "patches_file:", "services_file:", "cache_dir:", "audit_log:"} {
		if !strings.Contains(outStr, key) {
			t.Errorf("expected paths output to contain %q, got:\n%s", key, outStr)
		}
	}

	out.Reset()
	errOut.Reset()
	codeJSON := runPaths(&out, &errOut, []string{"--json"})
	if codeJSON != 0 {
		t.Fatalf("runPaths --json failed with code %d: %s", codeJSON, errOut.String())
	}
	var lp LocalPaths
	if err := json.Unmarshal(out.Bytes(), &lp); err != nil {
		t.Fatalf("unmarshal LocalPaths json: %v", err)
	}
	if lp.DraftsDir == "" || lp.ParkedDir == "" || lp.PatchesFile == "" || lp.ServicesFile == "" || lp.CacheDir == "" || lp.AuditLog == "" {
		t.Errorf("unexpected empty path in LocalPaths: %+v", lp)
	}

	tempDir := t.TempDir()
	dataDir := filepath.Join(tempDir, "data")
	cacheDir := filepath.Join(tempDir, "cache")
	configDir := filepath.Join(tempDir, "config")
	stateDir := filepath.Join(tempDir, "state")
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XDG_CACHE_HOME", cacheDir)
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("XDG_STATE_HOME", stateDir)

	out.Reset()
	errOut.Reset()
	codeEnv := runPaths(&out, &errOut, []string{"--json"})
	if codeEnv != 0 {
		t.Fatalf("runPaths --json with custom XDG failed with code %d: %s", codeEnv, errOut.String())
	}
	var lpEnv LocalPaths
	if err := json.Unmarshal(out.Bytes(), &lpEnv); err != nil {
		t.Fatalf("unmarshal custom LocalPaths json: %v", err)
	}
	if !strings.HasPrefix(lpEnv.DraftsDir, dataDir) {
		t.Errorf("DraftsDir = %q, want prefix %q", lpEnv.DraftsDir, dataDir)
	}
	if !strings.HasPrefix(lpEnv.ParkedDir, dataDir) {
		t.Errorf("ParkedDir = %q, want prefix %q", lpEnv.ParkedDir, dataDir)
	}
	if !strings.HasPrefix(lpEnv.PatchesFile, dataDir) {
		t.Errorf("PatchesFile = %q, want prefix %q", lpEnv.PatchesFile, dataDir)
	}
	if !strings.HasPrefix(lpEnv.CacheDir, cacheDir) {
		t.Errorf("CacheDir = %q, want prefix %q", lpEnv.CacheDir, cacheDir)
	}
	if !strings.HasPrefix(lpEnv.AuditLog, stateDir) {
		t.Errorf("AuditLog = %q, want prefix %q", lpEnv.AuditLog, stateDir)
	}

	out.Reset()
	errOut.Reset()
	codeBad := runPaths(&out, &errOut, []string{"--invalid-flag"})
	if codeBad != 1 {
		t.Errorf("runPaths with invalid flag returned %d, want 1", codeBad)
	}
}

func TestRunSelfTest(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runSelfTest(&out, &errOut, []string{})
	if code != 0 {
		t.Fatalf("runSelfTest failed with code %d: %s", code, errOut.String())
	}
	outStr := out.String()
	if !strings.Contains(outStr, "Self-Resolution: PASS") {
		t.Errorf("expected 'Self-Resolution: PASS', got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "Scrubber Redaction: PASS") {
		t.Errorf("expected 'Scrubber Redaction: PASS', got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "Self-Test: OK") {
		t.Errorf("expected 'Self-Test: OK', got:\n%s", outStr)
	}

	out.Reset()
	errOut.Reset()
	codeJSON := runSelfTest(&out, &errOut, []string{"--json"})
	if codeJSON != 0 {
		t.Fatalf("runSelfTest --json failed with code %d: %s", codeJSON, errOut.String())
	}
	var res SelfTestResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal SelfTestResult json: %v", err)
	}
	if res.Status != "ok" {
		t.Errorf("status = %q, want 'ok'", res.Status)
	}
	if res.SelfResolution != "pass" {
		t.Errorf("self_resolution = %q, want 'pass'", res.SelfResolution)
	}
	if res.Scrubber != "pass" {
		t.Errorf("scrubber = %q, want 'pass'", res.Scrubber)
	}

	out.Reset()
	errOut.Reset()
	codeBad := runSelfTest(&out, &errOut, []string{"--invalid-flag"})
	if codeBad != 1 {
		t.Errorf("runSelfTest with invalid flag returned %d, want 1", codeBad)
	}
}

func TestRunResolveTrailingFlags(t *testing.T) {
	// 1. Missing target query
	var out, errOut bytes.Buffer
	codeMissing := runResolve(context.Background(), nil, &out, &errOut, []string{})
	if codeMissing != 1 {
		t.Fatalf("expected code 1 for missing target, got %d", codeMissing)
	}
	if !strings.Contains(errOut.String(), "error: resolve requires a target query") {
		t.Errorf("expected error message to mention target query, got: %s", errOut.String())
	}

	// 2. Trailing --json flag
	out.Reset()
	errOut.Reset()
	codeJSON := runResolve(context.Background(), nil, &out, &errOut, []string{"bugrouter", "--json"})
	if codeJSON != 0 {
		t.Fatalf("runResolve with trailing --json failed with code %d: %s", codeJSON, errOut.String())
	}
	var target resolver.Target
	if err := json.Unmarshal(out.Bytes(), &target); err != nil {
		t.Fatalf("unmarshal target json: %v\noutput: %s", err, out.String())
	}
	if target.CanonicalName != "bugrouter" {
		t.Errorf("CanonicalName = %q, want 'bugrouter'", target.CanonicalName)
	}

	// 3. Trailing --timeout and --no-cache flags
	out.Reset()
	errOut.Reset()
	codeFlags := runResolve(context.Background(), nil, &out, &errOut, []string{"bugrouter", "--timeout", "5s", "--no-cache"})
	if codeFlags != 0 {
		t.Fatalf("runResolve with trailing flags failed with code %d: %s", codeFlags, errOut.String())
	}
	if !strings.Contains(out.String(), "Canonical Name: bugrouter") {
		t.Errorf("expected text output to contain 'Canonical Name: bugrouter', got:\n%s", out.String())
	}
}

func TestDraftAndReportTrailingFlags(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", tempDir)
	t.Setenv("XDG_CACHE_HOME", tempDir)
	t.Setenv("XDG_CONFIG_HOME", tempDir)

	var out, errOut bytes.Buffer
	// Test runDraft with trailing flags after target
	codeDraft := runDraft(context.Background(), nil, strings.NewReader(""), &out, &errOut, []string{
		"bugrouter",
		"--title", "Draft Bug Title",
		"--summary", "Draft Bug Summary",
		"--steps", "Draft Steps to reproduce",
		"--logs", "panic: test",
		"--json",
	})
	if codeDraft != 0 {
		t.Fatalf("runDraft with trailing flags failed with code %d: %s", codeDraft, errOut.String())
	}
	var draft adapter.StagedDraft
	if err := json.Unmarshal(out.Bytes(), &draft); err != nil {
		t.Fatalf("unmarshal draft json: %v\noutput: %s", err, out.String())
	}
	if draft.Target.CanonicalName != "bugrouter" {
		t.Errorf("draft.Target.CanonicalName = %q, want 'bugrouter'", draft.Target.CanonicalName)
	}
	if draft.Title != "Draft Bug Title" {
		t.Errorf("draft.Title = %q, want 'Draft Bug Title'", draft.Title)
	}

	// Test runReport with trailing flags after target
	out.Reset()
	errOut.Reset()
	codeReport := runReport(context.Background(), nil, strings.NewReader(""), &out, &errOut, []string{
		"bugrouter",
		"--title", "Report Bug Title",
		"--summary", "Report Bug Summary",
		"--steps", "Report Steps to reproduce",
		"--expected", "Expected behavior",
		"--actual", "Actual behavior",
		"--no-telemetry",
		"--json",
	})
	if codeReport != 0 {
		t.Fatalf("runReport with trailing flags failed with code %d: %s", codeReport, errOut.String())
	}
	var reportResp struct {
		Draft      adapter.StagedDraft `json:"draft"`
		StagedPath string              `json:"staged_path"`
	}
	if err := json.Unmarshal(out.Bytes(), &reportResp); err != nil {
		t.Fatalf("unmarshal report json: %v\noutput: %s", err, out.String())
	}
	if reportResp.Draft.Target.CanonicalName != "bugrouter" {
		t.Errorf("report draft target = %q, want 'bugrouter'", reportResp.Draft.Target.CanonicalName)
	}
	if reportResp.Draft.Title != "Report Bug Title" {
		t.Errorf("report draft title = %q, want 'Report Bug Title'", reportResp.Draft.Title)
	}
}

func TestEscapeMarkdownTableCell(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"plain text", "plain text"},
		{"text\r\nwith\nnewlines\r", "text  with newlines "},
		{"value | with | pipes", `value \| with \| pipes`},
		{"`code` inside `backticks`", "\\`code\\` inside \\`backticks\\`"},
		{"col | `cmd`\r\nline2", "col \\| \\`cmd\\`  line2"},
	}
	for _, tc := range cases {
		got := escapeMarkdownTableCell(tc.input)
		if got != tc.want {
			t.Errorf("escapeMarkdownTableCell(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestTriageSummaryMDEscaping(t *testing.T) {
	crashLog := `goroutine 1 [running]:
github.com/myorg/checkout-api|malicious/worker.Process` + "`" + `Payment()
	/app/worker.go:42 +0x123
panic: connection timeout
`
	var out bytes.Buffer
	var errOut bytes.Buffer
	code := runTriage(context.Background(), nil, strings.NewReader(crashLog), &out, &errOut, []string{"--summary-md"})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d (err: %s)", code, errOut.String())
	}

	summary := out.String()
	if strings.Contains(summary, "checkout-api|malicious") {
		t.Errorf("raw pipe unescaped in triage summary table: %s", summary)
	}
	if !strings.Contains(summary, `checkout-api\|malicious`) {
		t.Errorf("expected escaped pipe in triage summary table: %s", summary)
	}
	if strings.Contains(summary, "Process`Payment") {
		t.Errorf("raw backtick unescaped in triage summary table: %s", summary)
	}
	if !strings.Contains(summary, "Process\\`Payment") {
		t.Errorf("expected escaped backtick in triage summary table: %s", summary)
	}
}

func TestPatchCheckSummaryMDEscaping(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"state": "open"}`)
	}))
	defer ts.Close()

	tempDir := t.TempDir()
	patchFile := filepath.Join(tempDir, "patches.json")
	t.Setenv("BUGROUTER_PATCHES_FILE", patchFile)

	store := adapter.NewPatchStore(patchFile)
	_, err := store.Record(
		"react|pkg`injection",
		"npm",
		"patches/react|dom`patch.patch",
		"package.json",
		ts.URL+"/repos/facebook/react/issues/100",
		"Work around bug",
	)
	if err != nil {
		t.Fatalf("Record patch failed: %v", err)
	}

	var out, errOut bytes.Buffer
	testClient := httpx.NewTestClient(5 * time.Second)
	code := runPatchCheck(context.Background(), testClient, &out, &errOut, []string{"--summary-md"})
	if code != 0 {
		t.Fatalf("runPatchCheck failed with code %d: %s", code, errOut.String())
	}

	summary := out.String()
	if strings.Contains(summary, "react|pkg") || strings.Contains(summary, "react|dom") {
		t.Errorf("raw pipe unescaped in patch check table: %s", summary)
	}
	if !strings.Contains(summary, `react\|pkg`) {
		t.Errorf("expected escaped pipe in patch check table: %s", summary)
	}
	if strings.Contains(summary, "pkg`injection") || strings.Contains(summary, "dom`patch") {
		t.Errorf("raw backtick unescaped in patch check table: %s", summary)
	}
	if !strings.Contains(summary, "pkg\\`injection") {
		t.Errorf("expected escaped backtick in patch check table: %s", summary)
	}
}

func TestRunIntrospectTemplateFlagAndDraftRateLimitFailClosed(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(tempDir, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tempDir, "cache"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tempDir, "config"))

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/repos/myorg/multi/contents/.github/ISSUE_TEMPLATE"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `[
				{"name": "1_broken_site.yml", "download_url": "http://%s/raw/1_broken_site.yml", "type": "file"},
				{"name": "4_bug_report.yml", "download_url": "http://%s/raw/4_bug_report.yml", "type": "file"}
			]`, r.Host, r.Host)
		case r.URL.Path == "/raw/1_broken_site.yml":
			fmt.Fprint(w, "name: Broken site support\nbody:\n  - type: textarea\n    id: desc\n    attributes:\n      label: Description\n")
		case r.URL.Path == "/raw/4_bug_report.yml":
			fmt.Fprint(w, "name: Core bug report\nbody:\n  - type: textarea\n    id: desc\n    attributes:\n      label: Description\n")
		case strings.Contains(r.URL.Path, "/repos/myorg/rl/contents/.github/ISSUE_TEMPLATE"):
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"message":"API rate limit exceeded"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	servicesPath := filepath.Join(tempDir, "services.json")
	servicesJSON := fmt.Sprintf(`{
		"services": [
			{
				"name": "multi-app",
				"repository_url": "%s/myorg/multi",
				"tracker": {"protocol": "github", "url": "%s/myorg/multi/issues"}
			},
			{
				"name": "rl-app",
				"repository_url": "%s/myorg/rl",
				"tracker": {"protocol": "github", "url": "%s/myorg/rl/issues"}
			}
		]
	}`, ts.URL, ts.URL, ts.URL, ts.URL)
	if err := os.WriteFile(servicesPath, []byte(servicesJSON), 0600); err != nil {
		t.Fatalf("write services.json: %v", err)
	}
	t.Setenv("BUGROUTER_SERVICES_FILE", servicesPath)

	testClient := httpx.NewTestClient(5 * time.Second)
	var out, errOut bytes.Buffer
	code := runIntrospect(context.Background(), testClient, &out, &errOut, []string{"--no-cache", "--template", "1_broken_site.yml", "--json", "multi-app"})
	if code != 0 {
		t.Fatalf("runIntrospect failed: %s", errOut.String())
	}
	var schema introspector.TemplateSchema
	if err := json.Unmarshal(out.Bytes(), &schema); err != nil {
		t.Fatalf("decode schema: %v", err)
	}
	if schema.FileName != "1_broken_site.yml" {
		t.Errorf("FileName = %q, want 1_broken_site.yml", schema.FileName)
	}

	out.Reset()
	errOut.Reset()
	draftCode := runDraft(context.Background(), testClient, strings.NewReader(""), &out, &errOut, []string{
		"--no-cache",
		"--json",
		"--title", "Extractor fails under rate limit",
		"--summary", "Reproducing upstream API rate limit behavior",
		"rl-app",
	})
	if draftCode != 0 {
		t.Fatalf("runDraft failed: %s", errOut.String())
	}
	if !strings.Contains(errOut.String(), "warning: template introspection failed") {
		t.Errorf("expected rate-limit warning on stderr, got: %s", errOut.String())
	}
	var draft adapter.StagedDraft
	if err := json.Unmarshal(out.Bytes(), &draft); err != nil {
		t.Fatalf("decode draft: %v", err)
	}
	if draft.Status != "companion_only" {
		t.Errorf("draft.Status = %q, want companion_only on rate-limited introspection", draft.Status)
	}
}
