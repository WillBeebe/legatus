package legatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/legatus/internal/fariingest"
)

// IngestFiles reads report JSON files from disk and builds a DashboardData model.
// Missing, unreadable, symlinked, or non-regular files are captured as InvalidReport
// entries so healthy reports remain visible to the operator.
func IngestFiles(paths []string, opts Options) DashboardData {
	cfg := opts.normalized()
	inputs := make([]Input, 0, len(paths))
	for _, p := range paths {
		inputs = append(inputs, ReadFileInput(p, cfg.MaxInputBytes))
	}
	return Ingest(inputs, cfg)
}

// CollectDirJSONFiles returns sorted paths to all regular *.json files directly
// inside dir. Symbolic links, FIFOs, sockets, devices, and subdirectories are excluded.
func CollectDirJSONFiles(dir string) ([]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open directory %q: %w", dir, err)
	}
	defer root.Close()

	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory handle %q: %w", dir, err)
	}
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil, fmt.Errorf("read directory %q: %w", dir, err)
	}

	var names []string
	for _, e := range entries {
		if e.Type().IsDir() {
			continue
		}
		if !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			continue
		}
		if e.Type() != 0 && !e.Type().IsRegular() {
			continue
		}
		fi, err := root.Lstat(e.Name())
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	paths := make([]string, 0, len(names))
	for _, name := range names {
		paths = append(paths, filepath.Join(dir, name))
	}
	return paths, nil
}

// ReadDirInputs scans dir using an os.Root confinement handle, reading regular *.json
// files without following symbolic links or opening special files (such as FIFOs).
// Any *.json symlink or non-regular entry is rejected as an InvalidReport input
// without opening or exposing its target contents.
func ReadDirInputs(dir string, maxBytes int64) ([]Input, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInputBytes
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open directory %q: %w", dir, err)
	}
	defer root.Close()

	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory handle %q: %w", dir, err)
	}
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil, fmt.Errorf("read directory %q: %w", dir, err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	cleanDir := filepath.Clean(dir)
	inputs := make([]Input, 0, len(entries))
	for _, e := range entries {
		// Skip real subdirectories; symlinks to directories have ModeSymlink, not ModeDir.
		if e.Type().IsDir() {
			continue
		}
		name := e.Name()
		if !strings.EqualFold(filepath.Ext(name), ".json") {
			continue
		}
		source := filepath.Join(cleanDir, name)

		// Reject symlinks and special files before attempting any open.
		if e.Type() != 0 && !e.Type().IsRegular() {
			inputs = append(inputs, Input{
				Source: source,
				Err:    validateRegularMode(e.Type()),
			})
			continue
		}

		data, err := openRegularInRoot(root, name, maxBytes)
		if err != nil {
			inputs = append(inputs, Input{Source: source, Err: err})
			continue
		}
		inputs = append(inputs, Input{Source: source, Data: data})
	}
	return inputs, nil
}

// ReadLimited reads up to maxBytes+1 from r so callers can detect oversized streams.
func ReadLimited(r io.Reader, source string, maxBytes int64) Input {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInputBytes
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return Input{Source: source, Err: err}
	}
	return Input{Source: source, Data: data}
}

// ReadFileInput reads a single regular JSON report file from disk up to maxBytes
// without following symlinks or opening special files (such as FIFOs/devices).
func ReadFileInput(path string, maxBytes int64) Input {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInputBytes
	}
	cleanPath := filepath.Clean(path)
	data, err := openRegularFile(path, maxBytes)
	if err != nil {
		return Input{Source: cleanPath, Err: err}
	}
	return Input{Source: cleanPath, Data: data}
}

type sizeLimitError struct {
	actual int64
	limit  int64
}

func (e *sizeLimitError) Error() string {
	return fmt.Sprintf("input exceeds maximum allowed size (%d bytes > %d bytes limit)", e.actual, e.limit)
}

type unsafeFileError struct {
	reason string
}

func (e *unsafeFileError) Error() string {
	return e.reason
}

// ParseReport parses and validates a single agent-report/v1 JSON payload using
// DefaultMaxJSONDepth. It rejects invalid UTF-8, repeated JSON object keys at
// any nesting level, excessive nesting depth, trailing tokens, and schema errors.
func ParseReport(data []byte) (Report, map[string]any, []string, InvalidCode, error) {
	return ParseReportWithDepth(data, DefaultMaxJSONDepth)
}

// ParseReportWithDepth parses and validates a single agent-report/v1 JSON payload
// with an explicit maximum JSON nesting depth.
func ParseReportWithDepth(data []byte, maxDepth int) (Report, map[string]any, []string, InvalidCode, error) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxJSONDepth
	}
	if !utf8.Valid(data) {
		return Report{}, nil, nil, InvalidCodeInvalidUTF8, errors.New("input contains invalid UTF-8 bytes")
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return Report{}, nil, nil, InvalidCodeEmpty, errors.New("input is empty")
	}
	if hasUnpairedSurrogateEscape(trimmed) {
		return Report{}, nil, nil, InvalidCodeInvalidUTF8, errors.New("input contains unpaired UTF-16 surrogate escape")
	}

	if code, err := validateStrictJSON(trimmed, maxDepth); err != nil {
		return Report{}, nil, nil, code, err
	}

	var top map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return Report{}, nil, nil, InvalidCodeInvalidJSON, fmt.Errorf("top-level JSON value must be an object: %w", err)
		}
		return Report{}, nil, nil, InvalidCodeInvalidJSON, fmt.Errorf("malformed JSON: %w", err)
	}
	if top == nil {
		return Report{}, nil, nil, InvalidCodeInvalidJSON, errors.New("top-level JSON value must be an object, got null")
	}

	schemaRaw, hasSchema := top["schema"]
	var schema string
	schemaStrOK := hasSchema && decodeStrictString(schemaRaw, &schema) == nil

	projectRaw, hasProject := top["project"]
	var project string
	projectStrOK := hasProject && decodeStrictString(projectRaw, &project) == nil

	statusRaw, hasStatus := top["status"]
	var statusStr string
	statusStrOK := hasStatus && decodeStrictString(statusRaw, &statusStr) == nil

	summaryRaw, hasSummary := top["summary"]
	var summary string
	summaryStrOK := hasSummary && decodeStrictString(summaryRaw, &summary) == nil

	resultRaw, hasResult := top["result"]

	envChk, envErr := fariingest.TryIngestValidateEnvelopeFields(fariingest.EnvelopeCheckInF5{
		HasSchema: hasSchema, SchemaStrOk: schemaStrOK, SchemaEq: schema == SchemaVersion, SchemaVal: fitF5UTF8(schema, 128),
		HasProject: hasProject, ProjectStrOk: projectStrOK, ProjectNonEmpty: strings.TrimSpace(project) != "",
		HasStatus: hasStatus, StatusStrOk: statusStrOK, StatusVal: fitF5UTF8(statusStr, 64),
		HasSummary: hasSummary, SummaryStrOk: summaryStrOK, SummaryNonEmpty: strings.TrimSpace(summary) != "",
		HasResult: hasResult,
	})
	if envErr != nil {
		return Report{}, nil, nil, InvalidCodeInvalidJSON, envErr
	}
	if !envChk.Ok {
		return Report{}, nil, nil, InvalidCode(envChk.Code), errors.New(envChk.ErrorMsg)
	}
	status := Status(statusStr)

	resultMap, err := decodeResultObject(resultRaw)
	if err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidResult, err
	}

	// Record any extra top-level keys for transparency.
	var extraKeys []string
	for k := range top {
		switch k {
		case "schema", "project", "status", "summary", "result":
		default:
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)

	// Canonicalize result RawMessage deterministically.
	canonicalResult, err := json.Marshal(resultMap)
	if err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidResult, fmt.Errorf("marshal canonical result: %w", err)
	}

	rep := Report{
		Schema:  schema,
		Project: project,
		Status:  status,
		Summary: summary,
		Result:  json.RawMessage(canonicalResult),
	}
	return rep, resultMap, extraKeys, "", nil
}

type jsonFrame struct {
	kind          byte // '{' or '['
	expectKey     bool
	keys          map[string]struct{}
	reservedLower map[string]string
}

func isReservedEnvelopeKey(lower string) bool {
	ok, err := fariingest.TryIngestIsReservedEnvelopeKey(fitF5UTF8(lower, 64))
	return err == nil && ok
}

// validateStrictJSON performs a single streaming token pass before map decoding to
// enforce root-object structure, bounded nesting depth, zero repeated object keys
// at every depth (plus case-variant collisions on top-level envelope keys), and
// zero trailing tokens.
func validateStrictJSON(trimmed []byte, maxDepth int) (InvalidCode, error) {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	firstTok, err := dec.Token()
	if err != nil {
		return InvalidCodeInvalidJSON, fmt.Errorf("malformed JSON: %w", err)
	}
	delim, ok := firstTok.(json.Delim)
	if !ok || delim != '{' {
		return InvalidCodeInvalidJSON, errors.New("top-level JSON value must be an object")
	}

	stack := []jsonFrame{
		{
			kind:          '{',
			expectKey:     true,
			keys:          make(map[string]struct{}),
			reservedLower: make(map[string]string),
		},
	}

	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return InvalidCodeInvalidJSON, fmt.Errorf("malformed JSON: %w", err)
		}

		top := &stack[len(stack)-1]
		if d, isDelim := tok.(json.Delim); isDelim {
			switch d {
			case '{':
				if top.kind == '{' && top.expectKey {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected '{' where object key expected")
				}
				if len(stack)+1 > maxDepth {
					return InvalidCodeTooDeep, fmt.Errorf("JSON nesting depth exceeds maximum allowed depth (%d)", maxDepth)
				}
				stack = append(stack, jsonFrame{
					kind:      '{',
					expectKey: true,
					keys:      make(map[string]struct{}),
				})
			case '[':
				if top.kind == '{' && top.expectKey {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected '[' where object key expected")
				}
				if len(stack)+1 > maxDepth {
					return InvalidCodeTooDeep, fmt.Errorf("JSON nesting depth exceeds maximum allowed depth (%d)", maxDepth)
				}
				stack = append(stack, jsonFrame{kind: '['})
			case '}':
				if top.kind != '{' || !top.expectKey {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected '}'")
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].kind == '{' {
					stack[len(stack)-1].expectKey = true
				}
			case ']':
				if top.kind != '[' {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected ']'")
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].kind == '{' {
					stack[len(stack)-1].expectKey = true
				}
			}
			continue
		}

		if top.kind == '{' {
			if top.expectKey {
				key, isStr := tok.(string)
				if !isStr {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: object key must be a string")
				}
				if _, dup := top.keys[key]; dup {
					return InvalidCodeDuplicateKey, fmt.Errorf("duplicate JSON object key %q", key)
				}
				top.keys[key] = struct{}{}
				if len(stack) == 1 {
					lower := strings.ToLower(key)
					if isReservedEnvelopeKey(lower) {
						if prev, exists := top.reservedLower[lower]; exists && prev != key {
							return InvalidCodeDuplicateKey, fmt.Errorf("ambiguous case-variant top-level key %q conflicts with %q", key, prev)
						}
						top.reservedLower[lower] = key
					}
				}
				top.expectKey = false
			} else {
				// Scalar value for current key.
				top.expectKey = true
			}
		}
	}

	// Ensure no trailing tokens follow the root JSON object.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return InvalidCodeTrailingData, errors.New("unexpected trailing JSON data after root object")
		}
		return InvalidCodeTrailingData, fmt.Errorf("unexpected trailing data after root JSON object: %w", err)
	}
	return "", nil
}

// hasUnpairedSurrogateEscape detects lone UTF-16 surrogate escapes (\uD800-\uDFFF)
// inside JSON string literals, which encoding/json would otherwise silently turn into U+FFFD.
func hasUnpairedSurrogateEscape(data []byte) bool {
	inStr := false
	for pos := 0; pos < len(data); {
		end := pos + 32768
		if end > len(data) {
			end = len(data)
		}
		isFinal := end == len(data)
		out, err := fariingest.TryIngestScanSurrogateChunk(data[pos:end], inStr, isFinal)
		if err != nil {
			return true
		}
		if out.Unpaired {
			return true
		}
		inStr = out.InStrOut
		if out.ConsumedBytes <= 0 {
			break
		}
		pos += int(out.ConsumedBytes)
	}
	return false
}

func decodeStrictString(raw json.RawMessage, dst *string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return errors.New("must be a JSON string")
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("must be a valid JSON string: %w", err)
	}
	return nil
}

func decodeResultObject(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("field \"result\" must be a JSON object")
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("field \"result\" is not a valid JSON object: %w", err)
	}
	if m == nil {
		return nil, errors.New("field \"result\" must be a JSON object, got null")
	}
	return m, nil
}

// Ingest validates a slice of raw Inputs, computes provenance digests, detects
// duplicates relative to the retained report under the configured DedupePolicy,
// and returns a complete DashboardData.
func Ingest(inputs []Input, opts Options) DashboardData {
	cfg := opts.normalized()
	nowTime := cfg.Now().UTC()
	nowUTC := nowTime.Format(time.RFC3339)
	verIdx := indexVerificationMaps(cfg.VerificationMaps)

	allValid := make([]IngestedReport, 0, len(inputs))
	resultMapsByIndex := make(map[int]map[string]any, len(inputs))
	invalid := make([]InvalidReport, 0)

	for i, in := range inputs {
		idx := i + 1
		source := in.Source
		if strings.TrimSpace(source) == "" {
			source = fmt.Sprintf("<input-%d>", idx)
		}

		if in.Err != nil {
			invalid = append(invalid, makeReadInvalidReport(in.Err, source, idx, nowUTC))
			continue
		}

		sizeBytes := int64(len(in.Data))
		rawSum := sha256.Sum256(in.Data)
		rawHex := hex.EncodeToString(rawSum[:])

		if szChk, szErr := fariingest.TryIngestCheckInputSize(sizeBytes, cfg.MaxInputBytes); szErr != nil || !szChk.Ok {
			msg := ""
			if szErr != nil {
				msg = szErr.Error()
			} else {
				msg = szChk.ErrorMsg
			}
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{Source: source, InputIndex: idx, RawSHA256: rawHex, SizeBytes: sizeBytes, IngestedAt: nowUTC},
				Code:       InvalidCodeTooLarge, Message: msg,
			})
			continue
		}

		rep, resultMap, extraKeys, errCode, err := ParseReportWithDepth(in.Data, cfg.MaxJSONDepth)
		if err != nil {
			snippet := ""
			if !cfg.SkipFormatting {
				snippet = safeSnippet(in.Data)
			}
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{
					Source:     source,
					InputIndex: idx,
					RawSHA256:  rawHex,
					SizeBytes:  sizeBytes,
					IngestedAt: nowUTC,
				},
				Code:       errCode,
				Message:    err.Error(),
				RawSnippet: snippet,
			})
			continue
		}

		canonBytes, _ := json.Marshal(rep)
		canonSum := sha256.Sum256(canonBytes)
		canonHex := hex.EncodeToString(canonSum[:])

		verification := resolveReportVerification(in, rawHex, sizeBytes, source, verIdx)

		var (
			prettyResult string
			fields       []EvidenceField
			preview      []EvidenceField
			searchIndex  string
		)
		if !cfg.SkipFormatting {
			prettyResult = formatJSONBytesBounded(rep.Result, cfg.MaxPrettyBytes)
			fieldPrettyCap := cfg.MaxPrettyBytes
			if fieldPrettyCap > DefaultMaxFieldPrettyBytes {
				fieldPrettyCap = DefaultMaxFieldPrettyBytes
			}
			fields = extractEvidenceFields(resultMap, fieldPrettyCap)
			preview = fields
			if len(preview) > maxPreviewFields {
				preview = preview[:maxPreviewFields]
			}
			searchIndex = buildSearchIndex(rep, source, verification, fields)
		}

		normProject := strings.ToLower(strings.TrimSpace(rep.Project))
		ingested := IngestedReport{
			Report: rep,
			Provenance: Provenance{
				Source:          source,
				InputIndex:      idx,
				RawSHA256:       rawHex,
				CanonicalSHA256: canonHex,
				SizeBytes:       sizeBytes,
				IngestedAt:      nowUTC,
			},
			Verification:      verification,
			NormalizedProject: normProject,
			EvidenceFields:    fields,
			PreviewFields:     preview,
			ResultPrettyJSON:  prettyResult,
			ResultKeyCount:    len(resultMap),
			ExtraTopKeys:      extraKeys,
			SearchIndex:       searchIndex,
		}
		resultMapsByIndex[idx] = resultMap
		allValid = append(allValid, ingested)
	}

	displayed, skipped, exactDupes, conflictDupes := resolveDuplicates(allValid, cfg.Dedupe)

	// Extract Speculum/ecosystem reproduction records from retained agent-report/v1 payloads.
	var reproductions []ReproductionRecord
	for _, r := range displayed {
		if rm, ok := resultMapsByIndex[r.Provenance.InputIndex]; ok {
			recs := ExtractReproductionsFromReport(r, rm, nowTime)
			reproductions = append(reproductions, recs...)
		}
	}

	// Ingest optional standalone Speculum inputs (.speculum ZIP capsules or standalone JSON).
	for i, in := range cfg.SpeculumInputs {
		idx := len(inputs) + i + 1
		source := in.Source
		if strings.TrimSpace(source) == "" {
			source = fmt.Sprintf("<speculum-%d>", i+1)
		}
		if in.Err != nil {
			invalid = append(invalid, makeReadInvalidReport(in.Err, source, idx, nowUTC))
			continue
		}

		sizeBytes := int64(len(in.Data))
		rawSum := sha256.Sum256(in.Data)
		rawHex := hex.EncodeToString(rawSum[:])

		maxSpecBytes := cfg.MaxInputBytes
		if opts.MaxInputBytes <= 0 && (isZIPPayload(in.Data) || strings.EqualFold(filepath.Ext(source), ".speculum")) {
			maxSpecBytes = DefaultMaxCapsuleBytes
		}
		if szChk, szErr := fariingest.TryIngestCheckInputSize(sizeBytes, maxSpecBytes); szErr != nil || !szChk.Ok {
			msg := ""
			if szErr != nil {
				msg = szErr.Error()
			} else {
				msg = szChk.ErrorMsg
			}
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{Source: source, InputIndex: idx, RawSHA256: rawHex, SizeBytes: sizeBytes, IngestedAt: nowUTC},
				Code:       InvalidCodeTooLarge, Message: msg,
			})
			continue
		}

		recs, errCode, err := ParseSpeculumInput(source, in.Data, cfg.MaxJSONDepth, nowTime)
		if err != nil {
			snippet := ""
			if !cfg.SkipFormatting && !isZIPPayload(in.Data) {
				snippet = safeSnippet(in.Data)
			}
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{
					Source:     source,
					InputIndex: idx,
					RawSHA256:  rawHex,
					SizeBytes:  sizeBytes,
					IngestedAt: nowUTC,
				},
				Code:       errCode,
				Message:    err.Error(),
				RawSnippet: snippet,
			})
			continue
		}
		for j := range recs {
			recs[j].InputIndex = idx
		}
		reproductions = append(reproductions, recs...)
	}

	reproSummary := SummarizeReproductions(reproductions)
	historical := BuildHistoricalComparisons(reproductions)

	// Build deterministic unique project list.
	projectSet := make(map[string]struct{}, len(allValid))
	for _, r := range allValid {
		projectSet[r.NormalizedProject] = struct{}{}
	}
	projects := make([]string, 0, len(projectSet))
	for p := range projectSet {
		projects = append(projects, p)
	}
	sort.Strings(projects)

	var accC fariingest.CountsF5
	var accV fariingest.VerCountsF5
	for start := 0; start < len(displayed); start += 256 {
		end := start + 256
		if end > len(displayed) {
			end = len(displayed)
		}
		statuses := make([]string, end-start)
		verStates := make([]string, end-start)
		for i, r := range displayed[start:end] {
			statuses[i] = fitF5UTF8(string(r.Report.Status), 64)
			verStates[i] = fitF5UTF8(string(r.Verification.State), 64)
		}
		if next, err := fariingest.TryIngestTallyCountsChunk(accC, accV, statuses, verStates); err == nil {
			accC, accV = next.F0, next.F1
		}
	}
	finalC, err := fariingest.TryIngestFinalizeCounts(
		accC, int64(len(inputs)+len(cfg.SpeculumInputs)), int64(len(allValid)), int64(len(displayed)),
		int64(len(skipped)), int64(len(invalid)), int64(len(projects)),
		int64(exactDupes), int64(conflictDupes),
	)
	if err == nil {
		accC = finalC
	}
	counts := Counts{
		TotalInputs: int(accC.TotalInputs), Valid: int(accC.Valid), Displayed: int(accC.Displayed),
		OK: int(accC.Ok), Attention: int(accC.Attention), Error: int(accC.Err),
		UniqueProjects: int(accC.UniqueProjects), Duplicates: int(accC.Duplicates),
		ExactDuplicates: int(accC.ExactDuplicates), ConflictingDuplicates: int(accC.ConflictingDuplicates),
		SkippedDuplicates: int(accC.SkippedDuplicates), Invalid: int(accC.Invalid),
	}
	verCounts := VerificationCounts{
		Current: int(accV.Current), HistoricalOnly: int(accV.HistoricalOnly),
		Unsigned: int(accV.Unsigned), Invalid: int(accV.Invalid),
		TrustOutOfDate: int(accV.TrustOutOfDate),
	}

	fleet := computeFleetStatus(counts, reproSummary, len(cfg.SpeculumInputs) > 0)

	return DashboardData{
		Title:                 cfg.Title,
		Generator:             GeneratorID,
		Schema:                SchemaVersion,
		GeneratedAt:           nowUTC,
		DedupePolicy:          cfg.Dedupe,
		FleetStatus:           fleet,
		Counts:                counts,
		VerificationCounts:    verCounts,
		Reports:               displayed,
		SkippedDuplicates:     skipped,
		Invalid:               invalid,
		Projects:              projects,
		Reproductions:         reproductions,
		ReproductionSummary:   reproSummary,
		HistoricalComparisons: historical,
		CSP:                   dashboardCSP,
	}
}

func makeReadInvalidReport(err error, source string, idx int, nowUTC string) InvalidReport {
	var sizeErr *sizeLimitError
	var unsafeErr *unsafeFileError
	isSize := errors.As(err, &sizeErr)
	isUnsafe := errors.As(err, &unsafeErr)
	isPerm := errors.Is(err, fs.ErrPermission)
	var sizeBytes int64
	if isSize {
		sizeBytes = sizeErr.actual
	}
	codeStr, cerr := fariingest.TryIngestClassifyReadError(isSize, isUnsafe, isPerm)
	if cerr != nil {
		codeStr = string(InvalidCodeReadError)
	}
	return InvalidReport{
		Provenance: Provenance{Source: source, InputIndex: idx, SizeBytes: sizeBytes, IngestedAt: nowUTC},
		Code:       InvalidCode(codeStr), Message: err.Error(),
	}
}

// resolveDuplicates classifies duplicates consistently relative to each project's
// retained anchor report under policy (first report for keep/first, last report for last).
func resolveDuplicates(allValid []IngestedReport, policy DedupePolicy) ([]IngestedReport, []SkippedDuplicate, int, int) {
	if len(allValid) == 0 {
		return allValid, nil, 0, 0
	}
	anchorByProj := make(map[string]int, len(allValid))
	for i, r := range allValid {
		if policy == DedupeLast {
			anchorByProj[r.NormalizedProject] = i
		} else if _, exists := anchorByProj[r.NormalizedProject]; !exists {
			anchorByProj[r.NormalizedProject] = i
		}
	}
	policyStr := fitF5UTF8(string(policy), 32)
	annotated := make([]IngestedReport, len(allValid))
	keepMask := make([]bool, len(allValid))
	var skipped []SkippedDuplicate
	var exactDupes, conflictDupes int
	for i, r := range allValid {
		anchorIdx := anchorByProj[r.NormalizedProject]
		anchor := allValid[anchorIdx]
		dec, err := fariingest.TryIngestClassifyDupItem(
			policyStr, i == anchorIdx, int64(anchor.Provenance.InputIndex),
			fitF5UTF8(anchor.Provenance.Source, 4096), fitF5UTF8(anchor.Provenance.CanonicalSHA256, 128),
			fitF5UTF8(r.Provenance.CanonicalSHA256, 128),
		)
		if err != nil {
			panic(err)
		}
		if dec.IsExact {
			exactDupes++
		}
		if dec.IsConflict {
			conflictDupes++
		}
		if dec.MarkAnchorLater {
			annotated[anchorIdx].HasLaterDuplicate = true
		}
		if dec.IsSkipped {
			skipped = append(skipped, SkippedDuplicate{
				Project: r.Report.Project, Status: r.Report.Status, Provenance: r.Provenance,
				DuplicateKind: DuplicateKind(dec.DuplicateKind), RetainedIndex: int(dec.DuplicateOfIndex),
				RetainedSource: dec.DuplicateOfSource, DedupePolicyHit: DedupePolicy(dec.DedupePolicy),
			})
		}
		r.DuplicateKind = DuplicateKind(dec.DuplicateKind)
		r.DuplicateOfIndex = int(dec.DuplicateOfIndex)
		r.DuplicateOfSource = dec.DuplicateOfSource
		annotated[i] = r
		keepMask[i] = dec.Keep
	}
	displayed := make([]IngestedReport, 0, len(allValid))
	for i, r := range annotated {
		if keepMask[i] {
			displayed = append(displayed, r)
		}
	}
	return displayed, skipped, exactDupes, conflictDupes
}

func computeFleetStatus(c Counts, repro *ReproductionSummary, hasStandaloneSpeculum bool) FleetStatus {
	var reproTotal, reproUnver, reproExp, reproRev, reproMM, reproStale, reproInconc, reproUnavail int64
	if repro != nil {
		reproTotal = int64(repro.Total)
		reproUnver = int64(repro.Unverifiable)
		reproExp = int64(repro.Expired)
		reproRev = int64(repro.Revoked)
		reproMM = int64(repro.SignedMismatch)
		reproStale = int64(repro.Stale)
		reproInconc = int64(repro.Inconclusive)
		reproUnavail = int64(repro.Unavailable)
	}
	return FleetStatus(ComputeFleetStatusRule(
		int64(c.Displayed),
		int64(c.Invalid),
		int64(c.Error),
		int64(c.Attention),
		int64(c.ConflictingDuplicates),
		hasStandaloneSpeculum,
		reproTotal,
		reproUnver,
		reproExp,
		reproRev,
		reproMM,
		reproStale,
		reproInconc,
		reproUnavail,
	))
}

func extractEvidenceFields(result map[string]any, maxFieldPrettyBytes int) []EvidenceField {
	if len(result) == 0 {
		return nil
	}
	keys := make([]string, 0, len(result))
	for k := range result {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	fields := make([]EvidenceField, 0, len(keys))
	for _, k := range keys {
		v := result[k]
		switch typed := v.(type) {
		case nil:
			fields = append(fields, EvidenceField{Key: k, Value: "null", SummaryVal: "null"})
		case bool:
			s := fmt.Sprintf("%t", typed)
			fields = append(fields, EvidenceField{Key: k, Value: s, SummaryVal: s})
		case json.Number:
			s := typed.String()
			fields = append(fields, EvidenceField{Key: k, Value: s, SummaryVal: truncateRunes(s, 48)})
		case string:
			fields = append(fields, EvidenceField{Key: k, Value: typed, SummaryVal: truncateRunes(typed, 48)})
		default:
			compact, err := json.Marshal(typed)
			var formatted string
			if err != nil {
				formatted = fmt.Sprintf("%v", typed)
			} else {
				formatted = formatJSONBytesBounded(compact, maxFieldPrettyBytes)
			}
			fields = append(fields, EvidenceField{
				Key:        k,
				Value:      formatted,
				IsComplex:  true,
				SummaryVal: summarizeComplex(typed),
			})
		}
	}
	return fields
}

// formatJSONBytesBounded pretty-prints compact JSON using two-space indentation
// while capping formatted output to maxPrettyBytes; if indentation would exceed
// maxPrettyBytes, it aborts immediately and falls back to compact JSON.
func formatJSONBytesBounded(compact []byte, maxPrettyBytes int) string {
	if maxPrettyBytes <= 0 || len(compact) > maxPrettyBytes {
		return string(compact)
	}
	var out bytes.Buffer
	out.Grow(len(compact) + len(compact)/4)
	var inStr, esc bool
	var depth int64
	for pos := 0; pos < len(compact); {
		end := pos + 32768
		isLast := false
		if end >= len(compact) {
			end = len(compact)
			isLast = true
		}
		chunk := compact[pos:end]
		res, err := fariingest.TryIngestFormatJsonPlanSpans(chunk, isLast, inStr, esc, depth)
		if err != nil || res.Failed || (res.ConsumedBytes <= 0 && len(chunk) > 0) {
			return string(compact)
		}
		for _, op := range res.Ops {
			spanLen := int(op.CopyEnd - op.CopyStart)
			extra := 0
			switch op.Kind {
			case 1:
				extra = 1 + int(op.Depth)*2
			case 2:
				extra = 1 + int(op.Depth)*2 + 1
			case 3:
				extra = 1
			}
			if out.Len()+spanLen+extra > maxPrettyBytes {
				return string(compact)
			}
			if spanLen > 0 {
				out.Write(chunk[op.CopyStart:op.CopyEnd])
			}
			switch op.Kind {
			case 1:
				out.WriteByte('\n')
				for d := int64(0); d < op.Depth; d++ {
					out.WriteString("  ")
				}
			case 2:
				out.WriteByte('\n')
				for d := int64(0); d < op.Depth; d++ {
					out.WriteString("  ")
				}
				out.WriteByte(chunk[op.CopyEnd])
			case 3:
				out.WriteByte(' ')
			}
		}
		inStr, esc, depth = res.InStrOut, res.EscOut, res.DepthOut
		pos += int(res.ConsumedBytes)
	}
	return out.String()
}

func summarizeComplex(v any) string {
	switch typed := v.(type) {
	case map[string]any:
		if s, err := fariingest.TryIngestSummarizeComplex(true, false, int64(len(typed))); err == nil {
			return s
		}
	case []any:
		if s, err := fariingest.TryIngestSummarizeComplex(false, true, int64(len(typed))); err == nil {
			return s
		}
	default:
		if s, err := fariingest.TryIngestSummarizeComplex(false, false, 0); err == nil {
			return s
		}
	}
	return "object"
}

func appendLoweredUTF8Chunks(dst []string, s string, withSep bool) []string {
	low := strings.ToLower(s)
	if low == "" {
		return dst
	}
	if withSep {
		dst = append(dst, " ")
	}
	for pos := 0; pos < len(low); {
		end := pos + 1024
		if end >= len(low) {
			end = len(low)
		} else {
			for end > pos && !utf8.RuneStart(low[end]) {
				end--
			}
			if end == pos {
				end = pos + 1
			}
		}
		dst = append(dst, low[pos:end])
		pos = end
	}
	return dst
}

func buildSearchIndex(rep Report, source string, ver ReportVerification, fields []EvidenceField) string {
	headerFields := []string{
		rep.Project, string(rep.Status), string(ver.State), ver.State.Label(),
	}
	if ver.SignerID != "" {
		headerFields = append(headerFields, ver.SignerID)
	}
	headerFields = append(headerFields, rep.Summary, source)
	tokens := make([]string, 0, len(headerFields)*2)
	for _, hf := range headerFields {
		tokens = appendLoweredUTF8Chunks(tokens, hf, len(tokens) > 0)
	}
	var acc string
	for start := 0; start < len(tokens) && utf8.RuneCountInString(acc) < maxSearchIndexRunes; start += 128 {
		end := start + 128
		if end > len(tokens) {
			end = len(tokens)
		}
		if next, err := fariingest.TryIngestSearchIndexAppendTokens(acc, tokens[start:end]); err == nil {
			acc = next
		}
	}
	for start := 0; start < len(fields) && utf8.RuneCountInString(acc) < maxSearchIndexRunes; start += 128 {
		end := start + 128
		if end > len(fields) {
			end = len(fields)
		}
		batch := make([]fariingest.SearchFieldInF5, end-start)
		for i, f := range fields[start:end] {
			batch[i] = fariingest.SearchFieldInF5{
				Key:       fitF5UTF8(strings.ToLower(f.Key), 256),
				Val:       fitF5UTF8(strings.ToLower(f.Value), 1024),
				IsComplex: f.IsComplex,
			}
		}
		if next, ferr := fariingest.TryIngestSearchIndexAppendFields(acc, batch); ferr == nil {
			acc = next
		}
	}
	out, terr := fariingest.TryIngestTruncateRunes(acc, int64(maxSearchIndexRunes))
	if terr != nil {
		return acc
	}
	return out
}

func safeSnippet(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	truncated := len(data) > maxSnippetBytes
	raw := data
	if truncated {
		raw = raw[:maxSnippetBytes]
	}
	cleaned := fitF5UTF8(strings.ToValidUTF8(string(raw), "\uFFFD"), 4000)
	if s, err := fariingest.TryIngestSafeSnippet(cleaned, truncated); err == nil {
		return s
	}
	return cleaned
}

func truncateRunes(s string, maxRunes int) string {
	v, err := fariingest.TryIngestTruncateRunes(fitF5UTF8(s, 32768), int64(maxRunes))
	if err != nil {
		panic(err)
	}
	return v
}
