package main

import (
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
	"github.com/riccivr/bugrouter/internal/dedup"
	"github.com/riccivr/bugrouter/internal/httpx"
	"github.com/riccivr/bugrouter/internal/scrubber"
)

func printPrecheckSummary(out io.Writer, res *adapter.PrecheckResult) {
	if res == nil {
		return
	}
	if res.Reason != "" {
		fmt.Fprintf(out, "Bug Precheck:   %s (%s)\n", res.Action, res.Reason)
	}
	if len(res.Matches) > 0 {
		fmt.Fprintf(out, "\nKnown / Reported Bugs (%d match(es)):\n", len(res.Matches))
		for _, m := range res.Matches {
			urlPart := ""
			if m.Bug.UpstreamURL != "" {
				urlPart = "\n    " + m.Bug.UpstreamURL
			}
			fmt.Fprintf(out, "  - [%s] (%s/%s, %.0f%% via %s) %s%s\n",
				m.Bug.ID, m.Bug.Origin, m.Bug.Status, m.Score*100, m.Source, m.Bug.Title, urlPart)
		}
	}
	if len(res.Recorded) > 0 {
		fmt.Fprintf(out, "\nRecorded into Bug DB (%d new):\n", len(res.Recorded))
		for _, b := range res.Recorded {
			fmt.Fprintf(out, "  + [%s] %s (%s/%s) %s\n", b.ID, b.Package, b.Origin, b.Status, b.Title)
		}
	}
}

func runBug(ctx context.Context, httpClient *httpx.Client, out, errOut io.Writer, args []string) int {
	var subAction string
	var subArgs []string
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		subAction = "list"
		subArgs = args
	} else {
		subAction = args[0]
		subArgs = args[1:]
	}

	bugStore := adapter.NewBugStore("")
	patchStore := adapter.NewPatchStore("")

	switch subAction {
	case "list":
		fs := flag.NewFlagSet("bug list", flag.ContinueOnError)
		fs.SetOutput(errOut)
		pkg := fs.String("pkg", "", "filter by package substring")
		origin := fs.String("origin", "", "filter by origin (upstream, company_patch, internal)")
		status := fs.String("status", "", "filter by status (open, closed, patched, unknown)")
		tag := fs.String("tag", "", "filter by tag")
		jsonOut := fs.Bool("json", false, "output JSON array")
		if err := fs.Parse(subArgs); err != nil {
			return 1
		}
		bugs, err := bugStore.List(adapter.BugFilter{
			Package: *pkg,
			Origin:  adapter.BugOrigin(*origin),
			Status:  *status,
			Tag:     *tag,
		})
		if err != nil {
			fmt.Fprintf(errOut, "error: list bugs: %v\n", err)
			return 1
		}
		if *jsonOut {
			return encodeJSON(out, errOut, bugs)
		}
		if len(bugs) == 0 {
			fmt.Fprintln(out, "No tracked bugs in database.")
			return 0
		}
		fmt.Fprintf(out, "%-16s %-14s %-8s %-20s %-5s %s\n", "ID", "ORIGIN", "STATUS", "PACKAGE", "EDGES", "TITLE")
		fmt.Fprintln(out, strings.Repeat("-", 104))
		for _, b := range bugs {
			fmt.Fprintf(out, "%-16s %-14s %-8s %-20s %-5d %s\n",
				b.ID, b.Origin, b.Status, b.Package, len(b.Edges), b.Title)
		}
		return 0

	case "add":
		fs := flag.NewFlagSet("bug add", flag.ContinueOnError)
		fs.SetOutput(errOut)
		pkg := fs.String("pkg", "", "package or repository name (required)")
		title := fs.String("title", "", "bug title (required)")
		summary := fs.String("summary", "", "optional bug summary")
		eco := fs.String("ecosystem", "", "ecosystem (go, npm, cargo, python, os-pkg, custom)")
		origin := fs.String("origin", string(adapter.OriginUpstream), "origin: upstream, company_patch, internal")
		status := fs.String("status", "open", "status: open, closed, patched, unknown")
		issueURL := fs.String("url", "", "upstream issue URL")
		extID := fs.String("external-id", "", "upstream issue number/id")
		patchID := fs.String("patch-id", "", "linked patch ID from patches.json")
		var tags stringSlice
		fs.Var(&tags, "tag", "tag (repeatable)")
		jsonOut := fs.Bool("json", false, "output structured JSON")
		if err := fs.Parse(subArgs); err != nil {
			return 1
		}
		bug, created, err := bugStore.Add(adapter.AddBugInput{
			Package:     *pkg,
			Ecosystem:   *eco,
			Title:       *title,
			Summary:     *summary,
			Origin:      adapter.BugOrigin(*origin),
			Status:      *status,
			UpstreamURL: *issueURL,
			ExternalID:  *extID,
			PatchID:     *patchID,
			Tags:        tags,
		})
		if err != nil {
			fmt.Fprintf(errOut, "error: add bug: %v\n", err)
			return 1
		}
		if *jsonOut {
			return encodeJSON(out, errOut, map[string]any{
				"created": created,
				"bug":     bug,
			})
		}
		verb := "Updated existing"
		if created {
			verb = "Added"
		}
		fmt.Fprintf(out, "%s bug %s (%s, %s/%s): %s\n", verb, bug.ID, bug.Package, bug.Origin, bug.Status, bug.Title)
		return 0

	case "show":
		fs := flag.NewFlagSet("bug show", flag.ContinueOnError)
		fs.SetOutput(errOut)
		jsonOut := fs.Bool("json", false, "output structured JSON")
		if err := fs.Parse(subArgs); err != nil {
			return 1
		}
		if len(fs.Args()) < 1 {
			fmt.Fprintln(errOut, "error: bug show requires <id-or-url>")
			return 1
		}
		bug, err := bugStore.Get(fs.Args()[0])
		if err != nil {
			fmt.Fprintf(errOut, "error: %v\n", err)
			return 1
		}
		if *jsonOut {
			return encodeJSON(out, errOut, bug)
		}
		fmt.Fprintf(out, "ID:           %s\n", bug.ID)
		fmt.Fprintf(out, "Package:      %s\n", bug.Package)
		if bug.Ecosystem != "" {
			fmt.Fprintf(out, "Ecosystem:    %s\n", bug.Ecosystem)
		}
		fmt.Fprintf(out, "Origin:       %s\n", bug.Origin)
		fmt.Fprintf(out, "Status:       %s\n", bug.Status)
		fmt.Fprintf(out, "Title:        %s\n", bug.Title)
		if bug.UpstreamURL != "" {
			fmt.Fprintf(out, "Upstream URL: %s\n", bug.UpstreamURL)
		}
		if bug.ExternalID != "" {
			fmt.Fprintf(out, "External ID:  %s\n", bug.ExternalID)
		}
		if bug.PatchID != "" {
			fmt.Fprintf(out, "Patch ID:     %s\n", bug.PatchID)
		}
		if len(bug.Tags) > 0 {
			fmt.Fprintf(out, "Tags:         %s\n", strings.Join(bug.Tags, ", "))
		}
		if string(bug.Summary) != "" {
			fmt.Fprintf(out, "Summary:\n  %s\n", bug.Summary)
		}
		if len(bug.Edges) > 0 {
			fmt.Fprintf(out, "Edges (%d):\n", len(bug.Edges))
			for _, e := range bug.Edges {
				note := ""
				if e.Note != "" {
					note = " (" + e.Note + ")"
				}
				fmt.Fprintf(out, "  --[%s]--> %s%s\n", e.Relation, e.TargetID, note)
			}
		}
		return 0

	case "status":
		if len(subArgs) < 2 {
			fmt.Fprintln(errOut, "error: bug status requires <id> <open|closed|patched|unknown>")
			return 1
		}
		bug, err := bugStore.UpdateStatus(subArgs[0], subArgs[1])
		if err != nil {
			fmt.Fprintf(errOut, "error: update bug status: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "Updated bug %s status to %s.\n", bug.ID, bug.Status)
		return 0

	case "link":
		fs := flag.NewFlagSet("bug link", flag.ContinueOnError)
		fs.SetOutput(errOut)
		note := fs.String("note", "", "optional note describing the relationship")
		flagArgs, posArgs := splitInterleavedFlags(subArgs, map[string]bool{"note": true})
		if err := fs.Parse(flagArgs); err != nil {
			return 1
		}
		posArgs = append(posArgs, fs.Args()...)
		if len(posArgs) < 3 {
			fmt.Fprintln(errOut, "error: bug link requires <from-id> <relation> <to-id>")
			fmt.Fprintln(errOut, "Relations: blocks, depends_on, caused_by, duplicate_of, patched_by, relates_to")
			return 1
		}
		if err := bugStore.Link(posArgs[0], posArgs[2], adapter.BugRelation(posArgs[1]), *note); err != nil {
			fmt.Fprintf(errOut, "error: link bugs: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "Linked %s -[%s]-> %s\n", posArgs[0], posArgs[1], posArgs[2])
		return 0

	case "unlink":
		if len(subArgs) < 3 {
			fmt.Fprintln(errOut, "error: bug unlink requires <from-id> <relation> <to-id>")
			return 1
		}
		if err := bugStore.Unlink(subArgs[0], subArgs[2], adapter.BugRelation(subArgs[1])); err != nil {
			fmt.Fprintf(errOut, "error: unlink bugs: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "Unlinked %s -[%s]-> %s\n", subArgs[0], subArgs[1], subArgs[2])
		return 0

	case "graph":
		fs := flag.NewFlagSet("bug graph", flag.ContinueOnError)
		fs.SetOutput(errOut)
		format := fs.String("format", "tree", "output format: tree, flat, text, svg, mermaid, json")
		asciiOnly := fs.Bool("ascii", false, "use ASCII connectors instead of Unicode box-drawing")
		noColor := fs.Bool("no-color", false, "disable ANSI colors in tree output")
		flagArgs, posArgs := splitInterleavedFlags(subArgs, map[string]bool{"format": true})
		if err := fs.Parse(flagArgs); err != nil {
			return 1
		}
		posArgs = append(posArgs, fs.Args()...)
		var rootID string
		if len(posArgs) > 0 {
			rootID = posArgs[0]
		}
		g, err := bugStore.Graph(rootID)
		if err != nil {
			fmt.Fprintf(errOut, "error: build bug graph: %v\n", err)
			return 1
		}
		switch strings.ToLower(*format) {
		case "json":
			return encodeJSON(out, errOut, g)
		case "layout":
			return encodeJSON(out, errOut, adapter.LayoutGraph(g))
		case "svg":
			fmt.Fprint(out, adapter.FormatGraphSVG(adapter.LayoutGraph(g)))
			return 0
		case "mermaid":
			fmt.Fprint(out, adapter.FormatGraphMermaid(g))
			return 0
		case "flat", "text":
			fmt.Fprint(out, adapter.FormatGraphText(g))
			return 0
		case "tree":
			useColor := !*noColor && os.Getenv("NO_COLOR") == "" && isTerminalWriter(out)
			fmt.Fprint(out, adapter.FormatGraphTree(g, adapter.TreeOptions{
				Color: useColor,
				ASCII: *asciiOnly,
			}))
			return 0
		default:
			fmt.Fprintf(errOut, "error: unknown format %q (expected tree, flat, svg, mermaid, layout, json)\n", *format)
			return 1
		}

	case "sync-patches":
		fs := flag.NewFlagSet("bug sync-patches", flag.ContinueOnError)
		fs.SetOutput(errOut)
		jsonOut := fs.Bool("json", false, "output structured JSON")
		if err := fs.Parse(subArgs); err != nil {
			return 1
		}
		added, linked, err := bugStore.SyncFromPatches(patchStore)
		if err != nil {
			fmt.Fprintf(errOut, "error: sync patches: %v\n", err)
			return 1
		}
		if *jsonOut {
			return encodeJSON(out, errOut, map[string]any{
				"added":  added,
				"linked": linked,
			})
		}
		fmt.Fprintf(out, "Synced patches into bug DB: %d new node(s), %d edge(s) linked.\n", len(added), linked)
		return 0

	case "check":
		fs := flag.NewFlagSet("bug check", flag.ContinueOnError)
		fs.SetOutput(errOut)
		idFilter := fs.String("id", "", "only check bugs matching ID prefix")
		pkgFilter := fs.String("pkg", "", "only check bugs matching package substring")
		timeout := fs.Duration("timeout", 20*time.Second, "check timeout duration")
		jsonOut := fs.Bool("json", false, "output JSON array")
		if err := fs.Parse(subArgs); err != nil {
			return 1
		}
		if ctx == nil {
			ctx = context.Background()
		}
		checkCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		results, err := bugStore.CheckUpstreamStatuses(checkCtx, httpClient, *idFilter, *pkgFilter)
		if err != nil {
			fmt.Fprintf(errOut, "error: check tracked bugs: %v\n", err)
			return 1
		}
		if *jsonOut {
			return encodeJSON(out, errOut, results)
		}
		if len(results) == 0 {
			fmt.Fprintln(out, "No tracked bugs with upstream URLs to check.")
			return 0
		}
		for _, r := range results {
			state := r.UpstreamState
			if r.Changed {
				state = r.PreviousState + " -> " + r.UpstreamState
			}
			fmt.Fprintf(out, "- [%s] %s: %s\n", r.Bug.ID, r.Bug.Package, state)
			if r.CheckError != "" {
				fmt.Fprintf(out, "    error: %s\n", r.CheckError)
			}
			if len(r.UnblockedIDs) > 0 {
				fmt.Fprintf(out, "    UNBLOCKED: %s\n", strings.Join(r.UnblockedIDs, ", "))
			}
		}
		return 0

	case "check-exists":
		fs := flag.NewFlagSet("bug check-exists", flag.ContinueOnError)
		fs.SetOutput(errOut)
		noCache := fs.Bool("no-cache", false, "disable disk cache")
		timeout := fs.Duration("timeout", 15*time.Second, "request timeout duration")
		issueURL := fs.String("url", "", "optional upstream issue URL to check directly")
		jsonOut := fs.Bool("json", false, "output structured JSON")
		flagArgs, posArgs := splitInterleavedFlags(subArgs, map[string]bool{
			"timeout": true,
			"url":     true,
		})
		if err := fs.Parse(flagArgs); err != nil {
			return 1
		}
		posArgs = append(posArgs, fs.Args()...)
		if len(posArgs) < 2 {
			fmt.Fprintln(errOut, "error: bug check-exists requires <target> <title>")
			return 1
		}
		if ctx == nil {
			ctx = context.Background()
		}
		chkCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		if httpClient == nil {
			httpClient = httpx.NewClient(0)
		}
		target, err := resolveTarget(chkCtx, httpClient, posArgs[0], *noCache)
		if err != nil {
			fmt.Fprintf(errOut, "error: resolve target: %v\n", err)
			return 1
		}
		finder := dedup.NewFinder(httpClient)
		dups, dupErr := finder.FindDuplicates(chkCtx, *target, scrubber.Scrub(posArgs[1]))
		if dupErr != nil {
			var rlErr *httpx.RateLimitError
			if errors.As(dupErr, &rlErr) {
				fmt.Fprintf(errOut, "warning: upstream search rate-limited (%v); checking local bug DB only\n", dupErr)
			}
			dups = nil
		}
		res, err := bugStore.PrecheckAndTrack(*target, posArgs[1], "", "", dups, patchStore, adapter.PrecheckOptions{
			UpstreamURL: *issueURL,
		})
		if err != nil {
			fmt.Fprintf(errOut, "error: precheck: %v\n", err)
			return 1
		}
		if *jsonOut {
			code := 0
			if res.Action == "blocked_existing" {
				code = 2
			}
			if encErr := encodeJSON(out, errOut, res); encErr != 0 {
				return encErr
			}
			return code
		}
		if !res.Exists {
			fmt.Fprintf(out, "No matching bug found for %s: %q (safe to report).\n", target.CanonicalName, posArgs[1])
			return 0
		}
		printPrecheckSummary(out, res)
		if res.Action == "blocked_existing" {
			return 2
		}
		return 0

	case "rm":
		if len(subArgs) < 1 {
			fmt.Fprintln(errOut, "error: bug rm requires <id-or-url>")
			return 1
		}
		if err := bugStore.Remove(subArgs[0]); err != nil {
			fmt.Fprintf(errOut, "error: remove bug: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "Removed bug %s from database.\n", subArgs[0])
		return 0

	default:
		fmt.Fprintf(errOut, "error: unknown bug subcommand %q\n", subAction)
		fmt.Fprintln(errOut, "Usage: bugrouter bug <list|add|show|status|link|unlink|graph|sync-patches|check|check-exists|rm> [args...]")
		return 1
	}
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func encodeJSON(out, errOut io.Writer, v any) int {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(errOut, "error: encode json: %v\n", err)
		return 1
	}
	return 0
}

func cmdBug(args []string) {
	if code := runBug(context.Background(), nil, os.Stdout, os.Stderr, args); code != 0 {
		os.Exit(code)
	}
}
