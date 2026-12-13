package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/WillBeebe/legatus"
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

	switch args[0] {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "render":
		return runRender(args[1:], stdin, stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdin, stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "legatus: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `legatus — offline local operator console for agent-report/v1 reports

Usage:
  legatus demo
  legatus render -out <file.html> [flags] [report.json ...]
  legatus validate [flags] [report.json ...]
  legatus help

Subcommands:
  demo      Run offline synthetic self-check and print one agent-report/v1 JSON object to stdout.
  render    Generate a standalone, light, responsive HTML dashboard from report JSON files.
  validate  Validate report JSON files against agent-report/v1 and report diagnostics.

Render flags:
  -out, -o <path>        Required output HTML file path.
  -dir <path>            Optional directory of *.json report files (sorted lexically).
  -stdin                 Also read one JSON report from standard input.
  -title <text>          Custom dashboard title.
  -dedupe <policy>       Duplicate handling: keep (default), first, or last.
  -strict                Fail with exit code 1 without writing HTML if any input is invalid.
  -self-report <path>    Write Legatus's own agent-report/v1 JSON summary to <path>.

Validate flags:
  -dir <path>            Optional directory of *.json report files (sorted lexically).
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

func runRender(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		outPath        string
		outAlias       string
		dirPath        string
		title          string
		dedupeRaw      string
		strict         bool
		useStdin       bool
		selfReportPath string
	)
	fs.StringVar(&outPath, "out", "", "output HTML file path (required)")
	fs.StringVar(&outAlias, "o", "", "alias for -out")
	fs.StringVar(&dirPath, "dir", "", "optional directory of *.json reports")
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

	if outPath != "" && outAlias != "" && outPath != outAlias {
		fmt.Fprintf(stderr, "legatus render: conflicting -out (%q) and -o (%q) values\n", outPath, outAlias)
		return exitUsage
	}
	if outPath == "" {
		outPath = outAlias
	}
	if strings.TrimSpace(outPath) == "" {
		fmt.Fprintln(stderr, "legatus render: missing required -out <file.html> flag")
		return exitUsage
	}

	dedupePolicy, err := legatus.ParseDedupePolicy(dedupeRaw)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitUsage
	}

	inputs, err := collectInputs(dirPath, fs.Args(), useStdin, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "legatus render: %v\n", err)
		return exitError
	}

	data := legatus.Ingest(inputs, legatus.Options{
		Title:  title,
		Dedupe: dedupePolicy,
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

	fmt.Fprintf(
		stdout,
		"Rendered %s (%d bytes): %d valid (%d ok, %d attention, %d error), %d duplicate, %d invalid [fleet=%s]\n",
		outPath,
		len(htmlBytes),
		data.Counts.Valid,
		data.Counts.OK,
		data.Counts.Attention,
		data.Counts.Error,
		data.Counts.Duplicates,
		data.Counts.Invalid,
		data.FleetStatus,
	)
	return exitOK
}

func runValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dirPath      string
		useStdin     bool
		noDuplicates bool
		allowEmpty   bool
		format       string
	)
	fs.StringVar(&dirPath, "dir", "", "optional directory of *.json reports")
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

	if format != "json" && format != "text" {
		fmt.Fprintf(stderr, "legatus validate: invalid -format %q (allowed: json, text)\n", format)
		return exitUsage
	}

	inputs, err := collectInputs(dirPath, fs.Args(), useStdin, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "legatus validate: %v\n", err)
		return exitError
	}
	if len(inputs) == 0 && !allowEmpty {
		fmt.Fprintln(stderr, "legatus validate: no report inputs provided (pass file paths, -dir, -stdin, or -allow-empty)")
		return exitUsage
	}

	data := legatus.Ingest(inputs, legatus.Options{
		Dedupe: legatus.DedupeKeep,
	})

	failed := data.Counts.Invalid > 0 || (noDuplicates && data.Counts.Duplicates > 0)

	switch format {
	case "json":
		rep, err := legatus.BuildSelfReport("validate", data, "", nil)
		if err != nil {
			fmt.Fprintf(stderr, "legatus validate: build report: %v\n", err)
			return exitError
		}
		if failed && rep.Status == legatus.StatusOK {
			rep.Status = legatus.StatusAttention
		}
		if err := writeJSONLine(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "legatus validate: write stdout: %v\n", err)
			return exitError
		}
	case "text":
		fmt.Fprintf(
			stdout,
			"Validated %d input(s): %d valid, %d duplicate, %d invalid (fleet=%s)\n",
			data.Counts.TotalInputs,
			data.Counts.Valid,
			data.Counts.Duplicates,
			data.Counts.Invalid,
			data.FleetStatus,
		)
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

func collectInputs(dirPath string, fileArgs []string, useStdin bool, stdin io.Reader) ([]legatus.Input, error) {
	var paths []string
	if strings.TrimSpace(dirPath) != "" {
		dirFiles, err := legatus.CollectDirJSONFiles(dirPath)
		if err != nil {
			return nil, err
		}
		paths = append(paths, dirFiles...)
	}
	paths = append(paths, fileArgs...)

	inputs := make([]legatus.Input, 0, len(paths)+1)
	for _, p := range paths {
		inputs = append(inputs, legatus.ReadFileInput(p, legatus.DefaultMaxInputBytes))
	}
	if useStdin {
		inputs = append(inputs, legatus.ReadLimited(stdin, "<stdin>", legatus.DefaultMaxInputBytes))
	}
	return inputs, nil
}

func writeJSONLine(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func writeJSONFile(path string, v any) error {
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
	if err := tmp.Chmod(0o644); err != nil {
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
