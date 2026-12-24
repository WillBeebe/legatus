package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/WillBeebe/legatus"
	"github.com/WillBeebe/legatus/internal/faricli"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	subCmd, err := faricli.TryLegatusCliSubcommandValid(fitF5Len32(args[0]))
	if err != nil {
		subCmd = "unknown"
	}
	switch subCmd {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "render":
		return runRender(args[1:], stdin, stdout, stderr)
	case "repro":
		return runRepro(args[1:], stdin, stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdin, stdout, stderr)
	case "help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "legatus: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func fitF5Len32(s string) string {
	if len(s) <= 32 {
		return s
	}
	return ""
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `legatus — offline local operator console for agent-report/v1 reports

Usage:
  legatus demo
  legatus render -out <file.html> [flags] [report.json ...]
  legatus repro [flags] [capsule.speculum | report.json ...]
  legatus validate [flags] [report.json ...]
  legatus help

Subcommands:
  demo      Run offline synthetic self-check and print one agent-report/v1 JSON object to stdout.
  render    Generate a standalone, light, responsive HTML dashboard from report JSON & Speculum files.
  repro     Explore Speculum capsules/reports, 8-state verdicts, quorum/independence, and historical diffs.
  validate  Validate report JSON files against agent-report/v1 and report diagnostics.

Render flags:
  -out, -o <path>        Required output HTML file path.
  -dir <path>            Optional directory of regular *.json report files (sorted lexically).
  -verification <path>   Repeatable trusted local legatus/verification-map/v1 JSON file.
  -capsule <path>        Repeatable standalone .speculum capsule or Speculum JSON file (alias: -speculum).
  -speculum-dir <path>   Optional directory of regular *.speculum and *.json files (sorted lexically).
  -stdin                 Also read one JSON report from standard input.
  -title <text>          Custom dashboard title.
  -dedupe <policy>       Duplicate handling: keep (default), first, or last.
  -strict                Fail with exit code 1 without writing HTML if any input is invalid.
  -self-report <path>    Write Legatus's own agent-report/v1 JSON summary to <path>.

Repro flags:
  -dir <path>            Optional directory of regular *.speculum and *.json files (sorted lexically).
  -stdin                 Also read one JSON report or capsule from standard input.
  -out, -o <path>        Optional output HTML dashboard file path.
  -title <text>          Custom dashboard title when -out is specified.
  -strict                Fail with exit code 1 without writing HTML if any input is invalid.
  -allow-empty           Allow zero inputs without failing.
  -format <json|text>    Output format (default: json, conforming to agent-report/v1).
  -self-report <path>    Write Legatus's own agent-report/v1 JSON summary to <path>.

Validate flags:
  -dir <path>            Optional directory of regular *.json report files (sorted lexically).
  -verification <path>   Repeatable trusted local legatus/verification-map/v1 JSON file.
  -stdin                 Also read one JSON report from standard input.
  -no-duplicates         Exit 1 if duplicate project reports are detected.
  -allow-empty           Allow zero inputs without failing.
  -format <json|text>    Output format (default: json, conforming to agent-report/v1).
`)
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "legatus demo: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	rep, err := legatus.RunDemo()
	if err != nil {
		fmt.Fprintf(stderr, "legatus demo: %v\n", err)
		return exitError
	}
	if err := writeJSONLine(stdout, rep); err != nil {
		fmt.Fprintf(stderr, "legatus demo: write stdout: %v\n", err)
		return exitError
	}
	if rep.Status == legatus.StatusError {
		return exitError
	}
	return exitOK
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runRender(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		outPath        string
		outAlias       string
		dirPath        string
		speculumDir    string
		capsulePaths   stringSliceFlag
		verMapPaths    stringSliceFlag
		title          string
		dedupeRaw      string
		strict         bool
		useStdin       bool
		selfReportPath string
	)
	fs.StringVar(&outPath, "out", "", "output HTML file path (required)")
	fs.StringVar(&outAlias, "o", "", "alias for -out")
	fs.StringVar(&dirPath, "dir", "", "optional directory of *.json reports")
	fs.Var(&verMapPaths, "verification", "repeatable trusted local legatus/verification-map/v1 JSON file")
	fs.Var(&capsulePaths, "capsule", "repeatable .speculum capsule or standalone Speculum JSON file")
	fs.Var(&capsulePaths, "speculum", "alias for -capsule")
	fs.StringVar(&speculumDir, "speculum-dir", "", "optional directory of *.speculum and *.json files")
	fs.StringVar(&title, "title", legatus.DefaultTitle, "dashboard title")
	fs.StringVar(&dedupeRaw, "dedupe", string(legatus.DedupeKeep), "duplicate policy: keep, first, or last")
	fs.BoolVar(&strict, "strict", false, "exit non-zero without writing HTML if any input is invalid")
	fs.BoolVar(&useStdin, "stdin", false, "also read one report JSON from stdin")
	fs.StringVar(&selfReportPath, "self-report", "", "optional path to write Legatus agent-report/v1 JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	resOut, err := faricli.TryLegatusCliResolveOut(outPath, outAlias, true, "render")
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitUsage
	}
	if resOut.ExitCode != 0 {
		fmt.Fprintln(stderr, resOut.ErrorMsg)
		return exitUsage
	}
	outPath = resOut.ResolvedOut

	dedupePolicy, err := legatus.ParseDedupePolicy(dedupeRaw)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitUsage
	}

	inputs, fileSources, err := collectInputs(dirPath, fs.Args(), useStdin, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	specInputs, specSources, err := collectSpeculumInputs(speculumDir, capsulePaths, false, nil)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}
	verMaps, err := collectVerificationMaps(verMapPaths)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	allProtected := append(append([]string(nil), fileSources...), specSources...)
	allProtected = append(allProtected, verMapPaths...)
	if strings.TrimSpace(speculumDir) != "" {
		allProtected = append(allProtected, speculumDir)
	}

	// Reject aliases between outputs and collected inputs (or symlinks/dirs) before writing anything.
	if err := validateOutputAliases(outPath, selfReportPath, dirPath, allProtected); err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	data := legatus.Ingest(inputs, legatus.Options{
		Title:            title,
		Dedupe:           dedupePolicy,
		SpeculumInputs:   specInputs,
		VerificationMaps: verMaps,
	})

	if strict && data.Counts.Invalid > 0 {
		fmt.Fprintf(stderr, "legatus render: strict mode rejected %d invalid input(s):\n", data.Counts.Invalid)
		for _, inv := range data.Invalid {
			fmt.Fprintf(stderr, "  - [%s] %s: %s\n", inv.Code, inv.Provenance.Source, inv.Message)
		}
		return exitError
	}

	htmlBytes, err := legatus.RenderHTMLFile(outPath, data)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	if strings.TrimSpace(selfReportPath) != "" {
		selfRep, err := legatus.BuildSelfReport("render", data, filepath.Clean(outPath), htmlBytes)
		if err != nil {
			fmt.Fprintf(stderr, "legatus render: build self-report: %v\n", err)
			return exitError
		}
		if err := writeJSONFile(selfReportPath, selfRep); err != nil {
			fmt.Fprintf(stderr, "legatus render: write self-report: %v\n", err)
			return exitError
		}
	}

	reproTot := 0
	if data.ReproductionSummary != nil {
		reproTot = data.ReproductionSummary.Total
	}
	if line, err := faricli.TryLegatusCliFormatRenderSummary(
		outPath, int64(len(htmlBytes)), int64(data.Counts.Valid), int64(data.Counts.OK),
		int64(data.Counts.Attention), int64(data.Counts.Error), int64(data.Counts.Duplicates),
		int64(data.Counts.Invalid), int64(reproTot), string(data.FleetStatus),
	); err == nil {
		fmt.Fprintln(stdout, line)
	} else {
		fmt.Fprintf(stdout, "Rendered %s (%d bytes)\n", outPath, len(htmlBytes))
	}
	return exitOK
}

func runRepro(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("repro", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dirPath        string
		outPath        string
		outAlias       string
		title          string
		strict         bool
		useStdin       bool
		allowEmpty     bool
		format         string
		selfReportPath string
	)
	fs.StringVar(&dirPath, "dir", "", "optional directory of *.speculum and *.json files")
	fs.StringVar(&outPath, "out", "", "optional output HTML dashboard file path")
	fs.StringVar(&outAlias, "o", "", "alias for -out")
	fs.StringVar(&title, "title", "Legatus — Speculum Reproduction Explorer", "dashboard title when -out is used")
	fs.BoolVar(&strict, "strict", false, "exit non-zero without writing HTML if any input is invalid")
	fs.BoolVar(&useStdin, "stdin", false, "also read one capsule or JSON report from stdin")
	fs.BoolVar(&allowEmpty, "allow-empty", false, "succeed when zero inputs are provided")
	fs.StringVar(&format, "format", "json", "output format: json or text")
	fs.StringVar(&selfReportPath, "self-report", "", "optional path to write Legatus agent-report/v1 JSON summary")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	resOut, err := faricli.TryLegatusCliResolveOut(outPath, outAlias, false, "repro")
	if err != nil {
		fmt.Fprintf(stderr, "legatus repro: %v\n", err)
		return exitUsage
	}
	if resOut.ExitCode != 0 {
		fmt.Fprintln(stderr, resOut.ErrorMsg)
		return exitUsage
	}
	outPath = resOut.ResolvedOut
	fc, err := faricli.TryLegatusCliCheckFormat(format, "repro")
	if err != nil {
		fmt.Fprintf(stderr, "legatus repro: %v\n", err)
		return exitUsage
	}
	if fc.ExitCode != 0 {
		fmt.Fprintln(stderr, fc.ErrorMsg)
		return exitUsage
	}

	specInputs, fileSources, err := collectSpeculumInputs(dirPath, fs.Args(), useStdin, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "legatus repro: %v\n", err)
		return exitError
	}
	if len(specInputs) == 0 && !allowEmpty {
		fmt.Fprintln(stderr, "legatus repro: no capsule or report inputs provided (pass file paths, -dir, -stdin, or -allow-empty)")
		return exitUsage
	}

	if err := validateOutputAliases(outPath, selfReportPath, dirPath, fileSources); err != nil {
		fmt.Fprintf(stderr, "legatus repro: %v\n", err)
		return exitError
	}

	data := legatus.Ingest(nil, legatus.Options{
		Title:          title,
		Dedupe:         legatus.DedupeKeep,
		SpeculumInputs: specInputs,
		SkipFormatting: strings.TrimSpace(outPath) == "",
	})

	if strict && data.Counts.Invalid > 0 {
		fmt.Fprintf(stderr, "legatus repro: strict mode rejected %d invalid input(s):\n", data.Counts.Invalid)
		for _, inv := range data.Invalid {
			fmt.Fprintf(stderr, "  - [%s] %s: %s\n", inv.Code, inv.Provenance.Source, inv.Message)
		}
		return exitError
	}

	var htmlBytes []byte
	if strings.TrimSpace(outPath) != "" {
		htmlBytes, err = legatus.RenderHTMLFile(outPath, data)
		if err != nil {
			fmt.Fprintf(stderr, "legatus repro: %v\n", err)
			return exitError
		}
	}

	reproRep, err := buildReproAgentReport(data, filepath.Clean(outPath), htmlBytes)
	if err != nil {
		fmt.Fprintf(stderr, "legatus repro: build report: %v\n", err)
		return exitError
	}
	if strings.TrimSpace(selfReportPath) != "" {
		if err := writeJSONFile(selfReportPath, reproRep); err != nil {
			fmt.Fprintf(stderr, "legatus repro: write self-report: %v\n", err)
			return exitError
		}
	}

	switch format {
	case "json":
		if err := writeJSONLine(stdout, reproRep); err != nil {
			fmt.Fprintf(stderr, "legatus repro: write stdout: %v\n", err)
			return exitError
		}
	case "text":
		reproTotal := 0
		var rep, mm, unv, unav, inc, stale, exp, rev, qmet int64
		hasSum := data.ReproductionSummary != nil
		if s := data.ReproductionSummary; s != nil {
			reproTotal = s.Total
			rep, mm, unv, unav, inc, stale, exp, rev, qmet = int64(s.Reproduced), int64(s.SignedMismatch), int64(s.Unverifiable), int64(s.Unavailable), int64(s.Inconclusive), int64(s.Stale), int64(s.Expired), int64(s.Revoked), int64(s.QuorumMet)
		}
		if st, err := faricli.TryLegatusCliFormatReproSummary(
			int64(reproTotal), int64(len(data.HistoricalComparisons)), int64(data.Counts.Invalid),
			string(data.FleetStatus), hasSum, rep, mm, unv, unav, inc, stale, exp, rev, qmet,
		); err == nil {
			fmt.Fprintln(stdout, st.HeaderLine)
			if st.VerdictLine != "" {
				fmt.Fprintln(stdout, st.VerdictLine)
			}
		}
		for _, r := range data.Reproductions {
			if row, err := faricli.TryLegatusCliFormatReproRow(faricli.ReproRowInF5{
				VerdictLabel: fitCLIUTF8(r.VerdictLabel(), 64), DisplayTarget: fitCLIUTF8(r.DisplayTarget(), 1024), Method: fitCLIUTF8(r.Method, 128),
				Source: fitCLIUTF8(r.Source, 1024), HasQuorum: r.HasQuorum(), QuorumK: int64(r.QuorumK), QuorumN: int64(r.QuorumN),
				IndependenceBadge: fitCLIUTF8(r.IndependenceBadge(), 512), DisclosureBadge: fitCLIUTF8(r.DisclosureBadge(), 512),
			}); err == nil {
				fmt.Fprintln(stdout, row)
			}
		}
		for _, h := range data.HistoricalComparisons {
			if row, err := faricli.TryLegatusCliFormatHistRow(faricli.HistRowInF5{
				ArtifactName: fitCLIUTF8(h.ArtifactName, 1024), SourceRevision: fitCLIUTF8(h.SourceRevision, 256), RunCount: int64(h.RunCount),
				Transition: fitCLIUTF8(h.Transition, 64), LatestVerdict: fitCLIUTF8(h.LatestVerdict, 64), DigestFlip: h.DigestFlip,
				DigestFlipCount: int64(h.DigestFlipCount), StateRegression: h.StateRegression,
				MethodChanged: h.MethodChanged, EnvChanged: h.EnvironmentChanged,
			}); err == nil {
				fmt.Fprintln(stdout, row)
			}
		}
		for _, inv := range data.Invalid {
			fmt.Fprintf(stdout, "  INVALID [%s] %s: %s\n", inv.Code, inv.Provenance.Source, inv.Message)
		}
		if len(htmlBytes) > 0 {
			fmt.Fprintf(stdout, "Rendered %s (%d bytes)\n", outPath, len(htmlBytes))
		}
	}

	if data.Counts.Invalid > 0 {
		return exitError
	}
	return exitOK
}

func buildReproAgentReport(data legatus.DashboardData, outPath string, htmlBytes []byte) (legatus.Report, error) {
	reproTotal := 0
	if data.ReproductionSummary != nil {
		reproTotal = data.ReproductionSummary.Total
	}
	statusStr, err := faricli.TryLegatusCliReproSelfStatus(string(data.FleetStatus), int64(data.Counts.Invalid), int64(reproTotal))
	if err != nil {
		return legatus.Report{}, err
	}
	status := legatus.Status(statusStr)
	res := map[string]any{
		"mode":                   "repro",
		"fleet_status":           data.FleetStatus,
		"total_inputs":           data.Counts.TotalInputs,
		"invalid_reports":        data.Counts.Invalid,
		"reproduction_summary":   data.ReproductionSummary,
		"reproductions":          data.Reproductions,
		"historical_comparisons": data.HistoricalComparisons,
	}
	if len(htmlBytes) > 0 && outPath != "" && outPath != "." {
		res["output_path"] = outPath
		res["dashboard_bytes"] = len(htmlBytes)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return legatus.Report{}, err
	}
	summary, err := faricli.TryLegatusCliBuildReproSummaryText(int64(reproTotal), int64(len(data.HistoricalComparisons)), int64(data.Counts.Invalid), string(data.FleetStatus))
	if err != nil {
		return legatus.Report{}, err
	}
	return legatus.Report{
		Schema:  legatus.SchemaVersion,
		Project: legatus.ProjectName,
		Status:  status,
		Summary: summary,
		Result:  json.RawMessage(raw),
	}, nil
}

func collectSpeculumInputs(dirPath string, fileArgs []string, useStdin bool, stdin io.Reader) ([]legatus.Input, []string, error) {
	var inputs []legatus.Input
	var fileSources []string

	if strings.TrimSpace(dirPath) != "" {
		dirInputs, err := legatus.ReadSpeculumDirInputs(dirPath, legatus.DefaultMaxCapsuleBytes)
		if err != nil {
			return nil, nil, err
		}
		for _, in := range dirInputs {
			inputs = append(inputs, in)
			fileSources = append(fileSources, in.Source)
		}
	}
	for _, p := range fileArgs {
		in := legatus.ReadSpeculumFileInput(p, legatus.DefaultMaxCapsuleBytes)
		inputs = append(inputs, in)
		fileSources = append(fileSources, p)
	}
	if useStdin {
		inputs = append(inputs, legatus.ReadLimited(stdin, "<stdin>", legatus.DefaultMaxCapsuleBytes))
	}
	return inputs, fileSources, nil
}

func runValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dirPath      string
		verMapPaths  stringSliceFlag
		useStdin     bool
		noDuplicates bool
		allowEmpty   bool
		format       string
	)
	fs.StringVar(&dirPath, "dir", "", "optional directory of *.json reports")
	fs.Var(&verMapPaths, "verification", "repeatable trusted local legatus/verification-map/v1 JSON file")
	fs.BoolVar(&useStdin, "stdin", false, "also read one report JSON from stdin")
	fs.BoolVar(&noDuplicates, "no-duplicates", false, "fail if duplicate project reports are detected")
	fs.BoolVar(&allowEmpty, "allow-empty", false, "succeed when zero inputs are provided")
	fs.StringVar(&format, "format", "json", "output format: json or text")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}

	fc, err := faricli.TryLegatusCliCheckFormat(format, "validate")
	if err != nil {
		fmt.Fprintf(stderr, "legatus validate: %v\n", err)
		return exitUsage
	}
	if fc.ExitCode != 0 {
		fmt.Fprintln(stderr, fc.ErrorMsg)
		return exitUsage
	}

	inputs, _, err := collectInputs(dirPath, fs.Args(), useStdin, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "legatus validate: %v\n", err)
		return exitError
	}
	if len(inputs) == 0 && !allowEmpty {
		fmt.Fprintln(stderr, "legatus validate: no report inputs provided (pass file paths, -dir, -stdin, or -allow-empty)")
		return exitUsage
	}

	verMaps, err := collectVerificationMaps(verMapPaths)
	if err != nil {
		fmt.Fprintf(stderr, "legatus validate: %v\n", err)
		return exitError
	}

	data := legatus.Ingest(inputs, legatus.Options{
		Dedupe:           legatus.DedupeKeep,
		SkipFormatting:   true,
		VerificationMaps: verMaps,
	})

	valRes, err := faricli.TryLegatusCliValidateFailed(int64(data.Counts.Invalid), noDuplicates, int64(data.Counts.Duplicates), false, int64(data.Counts.Error), string(data.FleetStatus))
	if err != nil {
		fmt.Fprintf(stderr, "legatus validate: %v\n", err)
		return exitError
	}
	failed := valRes.F0

	switch format {
	case "json":
		rep, err := legatus.BuildSelfReport("validate", data, "", nil)
		if err != nil {
			fmt.Fprintf(stderr, "legatus validate: build report: %v\n", err)
			return exitError
		}
		if failed && rep.Status == legatus.StatusOK && valRes.F1 != "" {
			rep.Status = legatus.Status(valRes.F1)
		}
		if err := writeJSONLine(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "legatus validate: write stdout: %v\n", err)
			return exitError
		}
	case "text":
		if line, err := faricli.TryLegatusCliFormatValidateLine(
			int64(data.Counts.TotalInputs), int64(data.Counts.Valid),
			int64(data.Counts.Duplicates), int64(data.Counts.Invalid), string(data.FleetStatus),
		); err == nil {
			fmt.Fprintln(stdout, line)
		}
		for _, inv := range data.Invalid {
			fmt.Fprintf(stdout, "  INVALID [%s] %s: %s\n", inv.Code, inv.Provenance.Source, inv.Message)
		}
		for _, r := range data.Reports {
			if r.IsDuplicate() {
				fmt.Fprintf(stdout, "  DUPLICATE [%s] %s (project=%s, of #%d)\n", r.DuplicateKind, r.Provenance.Source, r.Report.Project, r.DuplicateOfIndex)
			}
		}
	}

	if failed {
		return exitError
	}
	return exitOK
}

func collectVerificationMaps(paths []string) ([]legatus.VerificationMap, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	maps := make([]legatus.VerificationMap, 0, len(paths))
	for _, p := range paths {
		vm, err := legatus.ReadVerificationMapFile(p, legatus.DefaultMaxInputBytes)
		if err != nil {
			return nil, err
		}
		maps = append(maps, vm)
	}
	return maps, nil
}

func collectInputs(dirPath string, fileArgs []string, useStdin bool, stdin io.Reader) ([]legatus.Input, []string, error) {
	var inputs []legatus.Input
	var fileSources []string

	if strings.TrimSpace(dirPath) != "" {
		dirInputs, err := legatus.ReadDirInputs(dirPath, legatus.DefaultMaxInputBytes)
		if err != nil {
			return nil, nil, err
		}
		for _, in := range dirInputs {
			inputs = append(inputs, in)
			fileSources = append(fileSources, in.Source)
		}
	}
	for _, p := range fileArgs {
		in := legatus.ReadFileInput(p, legatus.DefaultMaxInputBytes)
		inputs = append(inputs, in)
		fileSources = append(fileSources, p)
	}
	if useStdin {
		inputs = append(inputs, legatus.ReadLimited(stdin, "<stdin>", legatus.DefaultMaxInputBytes))
	}
	return inputs, fileSources, nil
}

type namedPath struct {
	label string
	raw   string
	canon string
	info  os.FileInfo
}

func validateOutputAliases(outPath, selfReportPath, dirPath string, inputPaths []string) error {
	outputs := []namedPath{}

	addOutput := func(label, raw string) error {
		if strings.TrimSpace(raw) == "" {
			return nil
		}
		if err := ensureSafeOutputFile(label, raw); err != nil {
			return err
		}
		np, err := resolveNamedPath(label, raw)
		if err != nil {
			return err
		}
		outputs = append(outputs, np)
		return nil
	}

	if err := addOutput("-out", outPath); err != nil {
		return err
	}
	if err := addOutput("-self-report", selfReportPath); err != nil {
		return err
	}

	// Assign OS file identity groups via os.SameFile so Fari checks both paths and hardlinks.
	outPairs := make([]faricli.PathCheckPairF5, len(outputs))
	var nextFileID int64 = 1
	for i, o := range outputs {
		var fid int64
		if o.info != nil {
			for j := 0; j < i; j++ {
				if outputs[j].info != nil && os.SameFile(o.info, outputs[j].info) {
					fid = outPairs[j].FileId
					break
				}
			}
			if fid == 0 {
				fid = nextFileID
				nextFileID++
			}
		}
		outPairs[i] = faricli.PathCheckPairF5{Label: o.label, Raw: o.raw, Canon: o.canon, FileId: fid}
	}

	var protected []namedPath
	if strings.TrimSpace(dirPath) != "" {
		if np, err := resolveNamedPath("-dir", dirPath); err == nil {
			protected = append(protected, np)
		}
	}
	for _, inPath := range inputPaths {
		if np, err := resolveNamedPath("input", inPath); err == nil {
			protected = append(protected, np)
		}
	}

	inPairs := make([]faricli.PathCheckPairF5, len(protected))
	for i, inp := range protected {
		var fid int64
		if inp.info != nil {
			for j, o := range outputs {
				if o.info != nil && os.SameFile(inp.info, o.info) {
					fid = outPairs[j].FileId
					break
				}
			}
		}
		inPairs[i] = faricli.PathCheckPairF5{Label: inp.label, Raw: inp.raw, Canon: inp.canon, FileId: fid}
	}

	if len(inPairs) == 0 {
		v, err := faricli.TryLegatusCliCheckPathConflicts(outPairs, nil, runtime.GOOS)
		if err != nil {
			return err
		}
		if v.ExitCode != 0 {
			return errors.New(v.ErrorMsg)
		}
		return nil
	}
	for start := 0; start < len(inPairs); start += 64 {
		end := start + 64
		if end > len(inPairs) {
			end = len(inPairs)
		}
		v, err := faricli.TryLegatusCliCheckPathConflicts(outPairs, inPairs[start:end], runtime.GOOS)
		if err != nil {
			return err
		}
		if v.ExitCode != 0 {
			return errors.New(v.ErrorMsg)
		}
	}
	return nil
}

func ensureSafeOutputFile(label, path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect %s path %q: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write %s to symlink %q", label, path)
	}
	if info.IsDir() {
		return fmt.Errorf("%s path %q is a directory", label, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to write %s to non-regular file %q", label, path)
	}
	return nil
}

func resolveNamedPath(label, raw string) (namedPath, error) {
	abs, err := filepath.Abs(raw)
	if err != nil {
		return namedPath{}, fmt.Errorf("resolve %s path %q: %w", label, raw, err)
	}
	canon := canonicalizePath(abs)
	info, _ := os.Stat(abs)
	return namedPath{
		label: label,
		raw:   raw,
		canon: canon,
		info:  info,
	}, nil
}

// canonicalizePath resolves symlinks along the deepest existing ancestor of abs
// so relative paths, symlinked parent dirs, and existing targets compare accurately.
func canonicalizePath(abs string) string {
	clean := filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return clean
		}
		tail = append([]string{base}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func fitCLIUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

func writeJSONLine(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func writeJSONFile(path string, v any) error {
	if err := ensureSafeOutputFile("-self-report", path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".legatus-report-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
