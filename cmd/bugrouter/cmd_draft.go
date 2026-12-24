package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/riccivr/bugrouter/internal/adapter"
	"github.com/riccivr/bugrouter/internal/cache"
	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/httpx"
	"github.com/riccivr/bugrouter/internal/introspector"
	"github.com/riccivr/bugrouter/internal/scrubber"
	"github.com/riccivr/bugrouter/internal/telemetry"
	"github.com/riccivr/bugrouter/internal/verifier"
)

// ReportOptions contains configuration flags for the interactive guided bug report wizard.
type ReportOptions struct {
	Query            string
	Template         string
	Title            string
	Summary          string
	StepsToReproduce string
	ExpectedBehavior string
	ActualBehavior   string
	Logs             string
	NoTelemetry      bool
	JSON             bool
	NoCache          bool
	AllowDuplicate   bool
	Timeout          time.Duration
}

func parseMarkdownBodyFile(raw string) (summary, steps, logs string) {
	lines := strings.Split(raw, "\n")
	type sectionType int
	const (
		secNone sectionType = iota
		secSummary
		secSteps
		secLogs
	)
	var currentSection sectionType
	var summaryLines, stepsLines, logsLines []string
	hasAnyRecognizedHeading := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			heading := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			lower := strings.ToLower(heading)
			switch {
			case lower == "summary":
				currentSection = secSummary
				hasAnyRecognizedHeading = true
				continue
			case lower == "steps to reproduce" || lower == "steps":
				currentSection = secSteps
				hasAnyRecognizedHeading = true
				continue
			case lower == "logs" || lower == "logs & output" || lower == "logs and output":
				currentSection = secLogs
				hasAnyRecognizedHeading = true
				continue
			default:
				if strings.HasPrefix(trimmed, "## ") {
					currentSection = secNone
					continue
				}
			}
		}

		switch currentSection {
		case secSummary:
			summaryLines = append(summaryLines, line)
		case secSteps:
			stepsLines = append(stepsLines, line)
		case secLogs:
			logsLines = append(logsLines, line)
		}
	}

	if !hasAnyRecognizedHeading {
		return strings.TrimSpace(raw), "", ""
	}

	summary = strings.TrimSpace(strings.Join(summaryLines, "\n"))
	steps = strings.TrimSpace(strings.Join(stepsLines, "\n"))
	logs = strings.TrimSpace(strings.Join(logsLines, "\n"))
	return summary, steps, logs
}

func runGuidedReport(ctx context.Context, in io.Reader, out io.Writer, httpClient *httpx.Client, opts ReportOptions) (*adapter.StagedDraft, string, error) {
	if httpClient == nil {
		httpClient = httpx.NewClient(0)
	}

	if opts.Query == "" {
		return nil, "", errors.New("report requires a target query")
	}

	if !opts.JSON {
		fmt.Fprintf(out, "==> Resolving software target %q...\n", opts.Query)
	}
	target, err := resolveTarget(ctx, httpClient, opts.Query, opts.NoCache)
	if err != nil {
		return nil, "", fmt.Errorf("resolve target %q: %w", opts.Query, err)
	}
	if !opts.JSON {
		fmt.Fprintf(out, "    Resolved: %s (tracker: %s [%s])\n", target.CanonicalName, target.Tracker.URL, target.Tracker.Protocol)
	}

	intro := introspector.New(httpClient)
	if !opts.NoCache {
		intro = intro.WithCache(cache.NewStore("", 0))
	}
	schema, introErr := intro.IntrospectWithOptions(ctx, *target, introspector.IntrospectOptions{
		Template:    opts.Template,
		ContextHint: opts.Title + " " + opts.Summary + " " + opts.Logs,
	})
	if introErr != nil {
		if !opts.JSON && !errors.Is(introErr, introspector.ErrNoTemplateFound) {
			fmt.Fprintf(out, "warning: template introspection failed: %v\n", introErr)
		}
		schema = nil
	}

	var sysTelemetry *telemetry.SystemTelemetry
	if !opts.NoTelemetry {
		if !opts.JSON {
			fmt.Fprintf(out, "==> Collecting hardware and OS telemetry...\n")
		}
		t := telemetry.Collect(ctx)
		sysTelemetry = &t
	}

	scanner := bufio.NewScanner(in)

	if strings.TrimSpace(opts.Title) == "" {
		if !opts.JSON {
			fmt.Fprintf(out, "\nEnter bug report title: ")
		}
		if scanner.Scan() {
			opts.Title = strings.TrimSpace(scanner.Text())
		}
	}

	if strings.TrimSpace(opts.Summary) == "" {
		if !opts.JSON {
			fmt.Fprintf(out, "Enter summary (describe the issue): ")
		}
		if scanner.Scan() {
			opts.Summary = strings.TrimSpace(scanner.Text())
		}
	}

	if strings.TrimSpace(opts.StepsToReproduce) == "" {
		if !opts.JSON {
			fmt.Fprintf(out, "Enter steps to reproduce: ")
		}
		if scanner.Scan() {
			opts.StepsToReproduce = strings.TrimSpace(scanner.Text())
		}
	}

	if strings.TrimSpace(opts.ExpectedBehavior) == "" {
		if !opts.JSON {
			fmt.Fprintf(out, "Enter expected behavior (optional, press Enter to skip): ")
		}
		if scanner.Scan() {
			opts.ExpectedBehavior = strings.TrimSpace(scanner.Text())
		}
	}

	if strings.TrimSpace(opts.ActualBehavior) == "" {
		if !opts.JSON {
			fmt.Fprintf(out, "Enter actual behavior (optional, press Enter to skip): ")
		}
		if scanner.Scan() {
			opts.ActualBehavior = strings.TrimSpace(scanner.Text())
		}
	}

	if strings.TrimSpace(opts.Logs) == "" {
		if !opts.JSON {
			fmt.Fprintf(out, "Enter error logs or console output (optional, press Enter to skip): ")
		}
		if scanner.Scan() {
			opts.Logs = strings.TrimSpace(scanner.Text())
		}
	}

	if scanErr := scanner.Err(); scanErr != nil {
		return nil, "", fmt.Errorf("read interactive input: %w", scanErr)
	}

	if strings.TrimSpace(opts.Title) == "" {
		return nil, "", errors.New("report title cannot be empty")
	}

	finder := dedup.NewFinder(httpClient)
	var dups []dedup.ExistingIssue
	if d, dupErr := finder.FindDuplicates(ctx, *target, scrubber.Scrub(opts.Title)); dupErr == nil {
		dups = d
	}
	bugStore := adapter.NewBugStore("")
	patchStore := adapter.NewPatchStore("")
	precheck, preErr := bugStore.PrecheckAndTrack(*target, opts.Title, opts.Summary, "", dups, patchStore, adapter.PrecheckOptions{})
	if preErr != nil && !opts.JSON {
		fmt.Fprintf(out, "warning: bug db precheck failed: %v\n", preErr)
	}
	if precheck != nil && precheck.Action == "blocked_existing" && !opts.AllowDuplicate {
		if !opts.JSON {
			printPrecheckSummary(out, precheck)
			fmt.Fprintln(out, "\nAborted draft creation because a matching bug is already tracked. Re-run with --allow-duplicate to draft anyway.")
		}
		return nil, "", fmt.Errorf("bug already exists: %s", precheck.Reason)
	}
	if !opts.JSON && len(dups) > 0 {
		fmt.Fprintf(out, "\nPotential Upstream Duplicates (%d found):\n", len(dups))
		for _, d := range dups {
			fmt.Fprintf(out, "  - [%s] (%.0f%% match) %s\n    %s\n", d.State, d.Score*100, d.Title, d.URL)
		}
	}

	draft, err := adapter.BuildDraft(adapter.DraftInput{
		Target:           *target,
		Title:            opts.Title,
		Summary:          opts.Summary,
		StepsToReproduce: opts.StepsToReproduce,
		ExpectedBehavior: opts.ExpectedBehavior,
		ActualBehavior:   opts.ActualBehavior,
		Logs:             opts.Logs,
		Template:         schema,
		IntrospectError:  introErr,
		Duplicates:       dups,
		Telemetry:        sysTelemetry,
	})
	if err != nil {
		return nil, "", fmt.Errorf("build draft: %w", err)
	}

	store := adapter.NewDraftStore("")
	stagedPath, err := store.Save(draft)
	if err != nil {
		return nil, "", fmt.Errorf("stage draft: %w", err)
	}

	if !opts.JSON {
		fmt.Fprintf(out, "\n--- Bug Report Staged ---\n")
		fmt.Fprintf(out, "Draft ID:       %s\n", draft.ID)
		fmt.Fprintf(out, "Staged File:    %s\n", stagedPath)
		fmt.Fprintf(out, "Canonical Name: %s\n", target.CanonicalName)
		fmt.Fprintf(out, "Tracker:        %s (%s)\n", target.Tracker.URL, target.Tracker.Protocol)
		if draft.SubmissionURL != "" {
			fmt.Fprintf(out, "Submission URL: %s\n", draft.SubmissionURL)
		}
		fmt.Fprintf(out, "\nQuality Assessment:\n")
		fmt.Fprintf(out, "  Score: %d/100 (Grade: %s, Passed: %t)\n", draft.Quality.Score, draft.Quality.Grade, draft.Quality.Passed)
		if len(draft.Quality.Issues) > 0 {
			fmt.Fprintf(out, "  Suggestions:\n")
			for _, issue := range draft.Quality.Issues {
				fmt.Fprintf(out, "    - %s\n", issue)
			}
		}
	}

	return draft, stagedPath, nil
}

func runDraft(ctx context.Context, httpClient *httpx.Client, in io.Reader, out, errOut io.Writer, args []string) int {
	fs := flag.NewFlagSet("draft", flag.ContinueOnError)
	fs.SetOutput(errOut)
	title := fs.String("title", "", "bug report title")
	summary := fs.String("summary", "", "summary of the issue")
	steps := fs.String("steps", "", "steps to reproduce")
	logs := fs.String("logs", "", "error logs or console output")
	templateName := fs.String("template", "", "upstream issue template filename or name")
	bodyFile := fs.String("body-file", "", "path to markdown body file or '-' for stdin")
	fromParked := fs.String("from-parked", "", "hydrate draft from previously parked bug ID")
	relatedDep := fs.String("related-dep", "", "secondary/related dependency to query for correlated stack evidence")
	timeout := fs.Duration("timeout", 15*time.Second, "request and probe timeout duration")
	strictQuality := fs.Bool("strict-quality", false, "reject draft if quality checks fail")
	allowDuplicate := fs.Bool("allow-duplicate", false, "create draft even if a matching bug already exists in bug DB or upstream")
	verifyCmd := fs.String("verify-cmd", "", "run bounded command to verify reproduction and attach proof")
	withTelemetry := fs.Bool("with-telemetry", false, "collect and attach local hardware/OS telemetry")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	noCache := fs.Bool("no-cache", false, "disable disk cache")

	flagArgs, posArgs := splitInterleavedFlags(args, map[string]bool{
		"title":       true,
		"summary":     true,
		"steps":       true,
		"logs":        true,
		"template":    true,
		"body-file":   true,
		"from-parked": true,
		"related-dep": true,
		"timeout":     true,
		"verify-cmd":  true,
	})

	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}

	if len(fs.Args()) > 0 {
		posArgs = append(posArgs, fs.Args()...)
	}

	var parkedBug *adapter.ParkedBug
	if *fromParked != "" {
		parkStore := adapter.NewParkedStore("")
		p, err := parkStore.Get(*fromParked)
		if err != nil {
			fmt.Fprintf(errOut, "error: load parked bug %s: %v\n", *fromParked, err)
			return 1
		}
		parkedBug = p
		if *title == "" {
			*title = parkedBug.Title
		}
		if *logs == "" && string(parkedBug.ErrorSnippet) != "" {
			*logs = string(parkedBug.ErrorSnippet)
		}
		if *summary == "" {
			if string(parkedBug.WorkaroundNote) != "" {
				*summary = fmt.Sprintf("Discovered anomaly in %s: %s\n\nWorkaround/Notes: %s", parkedBug.Dependency, parkedBug.Title, string(parkedBug.WorkaroundNote))
			} else {
				*summary = fmt.Sprintf("Discovered anomaly in %s: %s", parkedBug.Dependency, parkedBug.Title)
			}
		}
		if *steps == "" && parkedBug.WorkspaceFile != "" {
			*steps = fmt.Sprintf("Observed in %s", parkedBug.WorkspaceFile)
		}
		if *relatedDep == "" && parkedBug.RelatedDependency != "" {
			*relatedDep = parkedBug.RelatedDependency
		}
	}
	var targetQuery string
	if len(posArgs) > 0 {
		targetQuery = posArgs[0]
	} else if parkedBug != nil {
		targetQuery = parkedBug.Dependency
	} else {
		fmt.Fprintln(errOut, "error: draft requires a target query or --from-parked <id>")
		return 1
	}
	if strings.TrimSpace(*title) == "" {
		fmt.Fprintln(errOut, "error: --title is required")
		return 1
	}

	if *bodyFile != "" {
		var r io.Reader
		if *bodyFile == "-" {
			r = in
		} else {
			f, err := os.Open(*bodyFile)
			if err != nil {
				fmt.Fprintf(errOut, "error: open body file %s: %v\n", *bodyFile, err)
				return 1
			}
			defer f.Close()
			r = f
		}
		const maxBodyBytes = 512 * 1024
		data, err := io.ReadAll(io.LimitReader(r, maxBodyBytes))
		if err != nil {
			fmt.Fprintf(errOut, "error: read body file: %v\n", err)
			return 1
		}
		fSummary, fSteps, fLogs := parseMarkdownBodyFile(string(data))
		if *summary == "" {
			*summary = fSummary
		}
		if *steps == "" {
			*steps = fSteps
		}
		if *logs == "" {
			*logs = fLogs
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	if httpClient == nil {
		httpClient = httpx.NewClient(0)
	}
	target, err := resolveTarget(ctx, httpClient, targetQuery, *noCache)
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return 1
	}

	intro := introspector.New(httpClient)
	if !*noCache {
		intro = intro.WithCache(cache.NewStore("", 0))
	}
	schema, introErr := intro.IntrospectWithOptions(ctx, *target, introspector.IntrospectOptions{
		Template:    *templateName,
		ContextHint: *title + " " + *summary + " " + *logs,
	})
	if introErr != nil {
		if strings.TrimSpace(*templateName) != "" {
			fmt.Fprintf(errOut, "error: introspect template: %v\n", introErr)
			return 1
		}
		if !errors.Is(introErr, introspector.ErrNoTemplateFound) {
			fmt.Fprintf(errOut, "warning: template introspection failed: %v\n", introErr)
		}
		schema = nil
	}

	finder := dedup.NewFinder(httpClient)
	dups, dupErr := finder.FindDuplicates(ctx, *target, scrubber.Scrub(*title))
	if dupErr != nil {
		var rlErr *httpx.RateLimitError
		if errors.As(dupErr, &rlErr) {
			fmt.Fprintf(errOut, "warning: duplicate search failed (%v)\n", dupErr)
		}
		dups = nil
	}

	bugStore := adapter.NewBugStore("")
	patchStore := adapter.NewPatchStore("")
	precheck, preErr := bugStore.PrecheckAndTrack(*target, *title, *summary, "", dups, patchStore, adapter.PrecheckOptions{})
	if preErr != nil {
		fmt.Fprintf(errOut, "warning: bug db precheck failed: %v\n", preErr)
	}
	if precheck != nil && precheck.Action == "blocked_existing" && !*allowDuplicate {
		if *jsonOut {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			if err := enc.Encode(map[string]any{
				"blocked":  true,
				"precheck": precheck,
			}); err != nil {
				fmt.Fprintf(errOut, "error: encode json: %v\n", err)
				return 1
			}
			return 2
		}
		printPrecheckSummary(out, precheck)
		fmt.Fprintln(out, "\nDraft creation blocked because this bug is already tracked. Re-run with --allow-duplicate to override.")
		return 2
	}

	var proof *verifier.VerificationProof
	if *verifyCmd != "" {
		p, err := verifier.Verify(ctx, verifier.VerifyOptions{
			Command: *verifyCmd,
			Timeout: *timeout,
		})
		if err != nil {
			fmt.Fprintf(errOut, "error: verify reproduction: %v\n", err)
			return 1
		}
		proof = p
		if *logs == "" && proof.ScrubbedOutput != "" {
			*logs = string(proof.ScrubbedOutput)
		}
	}

	var sysTelemetry *telemetry.SystemTelemetry
	if *withTelemetry {
		t := telemetry.Collect(ctx)
		sysTelemetry = &t
	}

	var relatedIssues []dedup.ExistingIssue
	if *relatedDep != "" {
		relTarget, relErr := resolveTarget(ctx, httpClient, *relatedDep, *noCache)
		if relErr == nil && relTarget != nil {
			searchQuery := scrubber.Scrub(*title + " " + *summary)
			relDups, err := finder.FindDuplicates(ctx, *relTarget, searchQuery)
			if err == nil {
				relatedIssues = relDups
			}
		}
	}

	draft, err := adapter.BuildDraft(adapter.DraftInput{
		Target:            *target,
		Title:             *title,
		Summary:           *summary,
		StepsToReproduce:  *steps,
		Logs:              *logs,
		Template:          schema,
		IntrospectError:   introErr,
		Duplicates:        dups,
		Verification:      proof,
		Telemetry:         sysTelemetry,
		RelatedDependency: *relatedDep,
		RelatedIssues:     relatedIssues,
	})
	if err != nil {
		fmt.Fprintf(errOut, "error: build draft: %v\n", err)
		return 1
	}

	if *strictQuality && !draft.Quality.Passed {
		if *jsonOut {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			if err := enc.Encode(draft.Quality); err != nil {
				fmt.Fprintf(errOut, "encode json: %v\n", err)
			}
		} else {
			fmt.Fprintf(errOut, "error: strict quality gate failed (Score: %d/100, Grade: %s):\n", draft.Quality.Score, draft.Quality.Grade)
			for _, issue := range draft.Quality.Issues {
				fmt.Fprintf(errOut, "  - %s\n", issue)
			}
		}
		return 2
	}

	draftStore := adapter.NewDraftStore("")
	savedPath, err := draftStore.Save(draft)
	if err != nil {
		fmt.Fprintf(errOut, "error: save draft: %v\n", err)
		return 1
	}

	if parkedBug != nil {
		parkedBug.Status = "triaged"
		parkStore := adapter.NewParkedStore("")
		if parkSaveErr := parkStore.Save(parkedBug); parkSaveErr != nil {
			fmt.Fprintf(errOut, "warning: update parked bug %s status: %v\n", parkedBug.ID, parkSaveErr)
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(draft); err != nil {
			fmt.Fprintf(errOut, "error: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(out, "Draft ID:       %s\n", draft.ID)
	fmt.Fprintf(out, "Status:         %s\n", draft.Status)
	fmt.Fprintf(out, "Staged Path:    %s\n", savedPath)
	fmt.Fprintf(out, "Target:         %s\n", draft.Target.CanonicalName)
	fmt.Fprintf(out, "Title:          %s\n", draft.Title)
	fmt.Fprintf(out, "Quality:        %d/100 (%s, passed=%t)\n", draft.Quality.Score, draft.Quality.Grade, draft.Quality.Passed)
	if draft.Status == "companion_only" {
		reason := "upstream AI/LLM opt-out policy"
		if draft.Template != nil && draft.Template.Policy != nil && draft.Template.Policy.OptOutReason != "" {
			reason = draft.Template.Policy.OptOutReason
		} else if len(draft.Warnings) > 0 {
			reason = draft.Warnings[0]
		}
		fmt.Fprintf(out, "Companion Only: automated submission blocked (%s)\n", reason)
	}
	if draft.Template != nil && draft.Template.FileName != "" {
		fmt.Fprintf(out, "Template:       %s\n", draft.Template.FileName)
	}
	for _, w := range draft.Warnings {
		fmt.Fprintf(out, "Warning:        %s\n", w)
	}
	if draft.SubmissionURL != "" {
		fmt.Fprintf(out, "Submission URL: %s\n", draft.SubmissionURL)
	}
	if len(draft.PotentialDuplicates) > 0 {
		fmt.Fprintf(out, "\nPotential Upstream Duplicates (%d found):\n", len(draft.PotentialDuplicates))
		for _, d := range draft.PotentialDuplicates {
			fmt.Fprintf(out, "  - [%s] (%.0f%% match) %s\n    %s\n", d.State, d.Score*100, d.Title, d.URL)
		}
	}
	if draft.DebbugsEmail != "" {
		fmt.Fprintf(out, "\n--- Debbugs Email ---\n%s\n", draft.DebbugsEmail)
	}
	return 0
}

func cmdDraft(args []string) {
	if code := runDraft(context.Background(), nil, os.Stdin, os.Stdout, os.Stderr, args); code != 0 {
		os.Exit(code)
	}
}

func runReport(ctx context.Context, httpClient *httpx.Client, in io.Reader, out, errOut io.Writer, args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(errOut)
	title := fs.String("title", "", "bug report title")
	summary := fs.String("summary", "", "summary of the issue")
	steps := fs.String("steps", "", "steps to reproduce")
	expected := fs.String("expected", "", "expected behavior")
	actual := fs.String("actual", "", "actual behavior")
	logs := fs.String("logs", "", "error logs or console output")
	templateName := fs.String("template", "", "upstream issue template filename or name")
	fs.Bool("with-telemetry", false, "collect hardware/OS telemetry (default enabled)")
	noTelemetry := fs.Bool("no-telemetry", false, "disable hardware/OS telemetry collection")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	noCache := fs.Bool("no-cache", false, "disable disk cache")
	allowDuplicate := fs.Bool("allow-duplicate", false, "create draft even if a matching bug already exists in bug DB or upstream")
	timeout := fs.Duration("timeout", 20*time.Second, "request and probe timeout duration")

	flagArgs, posArgs := splitInterleavedFlags(args, map[string]bool{
		"title":    true,
		"summary":  true,
		"steps":    true,
		"expected": true,
		"actual":   true,
		"logs":     true,
		"template": true,
		"timeout":  true,
	})

	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}

	if len(fs.Args()) > 0 {
		posArgs = append(posArgs, fs.Args()...)
	}

	if len(posArgs) < 1 {
		fmt.Fprintln(errOut, "error: report requires a target query")
		return 1
	}

	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	if httpClient == nil {
		httpClient = httpx.NewClient(0)
	}

	opts := ReportOptions{
		Query:            posArgs[0],
		Template:         *templateName,
		Title:            *title,
		Summary:          *summary,
		StepsToReproduce: *steps,
		ExpectedBehavior: *expected,
		ActualBehavior:   *actual,
		Logs:             *logs,
		NoTelemetry:      *noTelemetry,
		JSON:             *jsonOut,
		NoCache:          *noCache,
		AllowDuplicate:   *allowDuplicate,
		Timeout:          *timeout,
	}

	draft, stagedPath, err := runGuidedReport(ctx, in, out, httpClient, opts)
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if encErr := enc.Encode(map[string]any{
			"draft":       draft,
			"staged_path": stagedPath,
		}); encErr != nil {
			fmt.Fprintf(errOut, "error: encode json: %v\n", encErr)
			return 1
		}
	}
	return 0
}

func cmdReport(args []string) {
	if code := runReport(context.Background(), nil, os.Stdin, os.Stdout, os.Stderr, args); code != 0 {
		os.Exit(code)
	}
}
