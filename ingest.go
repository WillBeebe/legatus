package legatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// IngestFiles reads report JSON files from disk and builds a DashboardData model.
// Missing or unreadable files are captured as InvalidReport entries (code read_error)
// so healthy reports remain visible to the operator.
func IngestFiles(paths []string, opts Options) DashboardData {
	cfg := opts.normalized()
	inputs := make([]Input, 0, len(paths))
	for _, p := range paths {
		inputs = append(inputs, ReadFileInput(p, cfg.MaxInputBytes))
	}
	return Ingest(inputs, cfg)
}

// CollectDirJSONFiles returns sorted paths to all *.json regular files directly inside dir.
func CollectDirJSONFiles(dir string) ([]string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("stat directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%q is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read directory %q: %w", dir, err)
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(paths)
	return paths, nil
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

// ReadFileInput reads a single JSON report file from disk up to maxBytes,
// capturing read errors or size-limit violations inside the returned Input.
func ReadFileInput(path string, maxBytes int64) Input {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInputBytes
	}
	cleanPath := filepath.Clean(path)
	info, err := os.Stat(path)
	if err != nil {
		return Input{Source: cleanPath, Err: err}
	}
	if info.IsDir() {
		return Input{Source: cleanPath, Err: fmt.Errorf("path is a directory, expected a JSON report file")}
	}
	if info.Size() > maxBytes {
		return Input{
			Source: cleanPath,
			Err: &sizeLimitError{
				actual: info.Size(),
				limit:  maxBytes,
			},
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return Input{Source: cleanPath, Err: err}
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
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

// ParseReport parses and validates a single agent-report/v1 JSON payload.
// It returns the validated Report, its parsed result map, any non-standard
// top-level keys, and an error classifying any schema/format violation.
func ParseReport(data []byte) (Report, map[string]any, []string, InvalidCode, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return Report{}, nil, nil, InvalidCodeEmpty, errors.New("input is empty")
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
	// Ensure no trailing non-whitespace tokens follow the root JSON object.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return Report{}, nil, nil, InvalidCodeTrailingData, errors.New("unexpected trailing JSON data after root object")
		}
		return Report{}, nil, nil, InvalidCodeTrailingData, fmt.Errorf("unexpected trailing data after root JSON object: %w", err)
	}

	// Required field: schema
	schemaRaw, ok := top["schema"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeInvalidSchema, fmt.Errorf("missing required field \"schema\" (expected %q)", SchemaVersion)
	}
	var schema string
	if err := decodeStrictString(schemaRaw, &schema); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"schema\": %w", err)
	}
	if schema != SchemaVersion {
		return Report{}, nil, nil, InvalidCodeInvalidSchema, fmt.Errorf("unsupported schema %q (expected %q)", schema, SchemaVersion)
	}

	// Required field: project
	projectRaw, ok := top["project"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("missing required field \"project\"")
	}
	var project string
	if err := decodeStrictString(projectRaw, &project); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"project\": %w", err)
	}
	if strings.TrimSpace(project) == "" {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("field \"project\" must be a non-empty string")
	}

	// Required field: status
	statusRaw, ok := top["status"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeInvalidStatus, errors.New("missing required field \"status\" (allowed: ok, attention, error)")
	}
	var statusStr string
	if err := decodeStrictString(statusRaw, &statusStr); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"status\": %w", err)
	}
	status := Status(statusStr)
	if !status.Valid() {
		return Report{}, nil, nil, InvalidCodeInvalidStatus, fmt.Errorf("invalid status %q (allowed: ok, attention, error)", statusStr)
	}

	// Required field: summary
	summaryRaw, ok := top["summary"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("missing required field \"summary\"")
	}
	var summary string
	if err := decodeStrictString(summaryRaw, &summary); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"summary\": %w", err)
	}
	if strings.TrimSpace(summary) == "" {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("field \"summary\" must be a non-empty string")
	}

	// Required field: result (must be a JSON object)
	resultRaw, ok := top["result"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeInvalidResult, errors.New("missing required field \"result\" (must be a JSON object)")
	}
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
// duplicates, applies the configured DedupePolicy, and returns a complete DashboardData.
func Ingest(inputs []Input, opts Options) DashboardData {
	cfg := opts.normalized()
	nowUTC := cfg.Now().UTC().Format(time.RFC3339)

	allValid := make([]IngestedReport, 0, len(inputs))
	invalid := make([]InvalidReport, 0)

	for i, in := range inputs {
		idx := i + 1
		source := in.Source
		if strings.TrimSpace(source) == "" {
			source = fmt.Sprintf("<input-%d>", idx)
		}

		if in.Err != nil {
			code := InvalidCodeReadError
			var sizeErr *sizeLimitError
			var sizeBytes int64
			if errors.As(in.Err, &sizeErr) {
				code = InvalidCodeTooLarge
				sizeBytes = sizeErr.actual
			}
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{
					Source:     source,
					InputIndex: idx,
					SizeBytes:  sizeBytes,
					IngestedAt: nowUTC,
				},
				Code:    code,
				Message: in.Err.Error(),
			})
			continue
		}

		sizeBytes := int64(len(in.Data))
		rawSum := sha256.Sum256(in.Data)
		rawHex := hex.EncodeToString(rawSum[:])

		if sizeBytes > cfg.MaxInputBytes {
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{
					Source:     source,
					InputIndex: idx,
					RawSHA256:  rawHex,
					SizeBytes:  sizeBytes,
					IngestedAt: nowUTC,
				},
				Code:       InvalidCodeTooLarge,
				Message:    fmt.Sprintf("input exceeds maximum allowed size (%d bytes > %d bytes limit)", sizeBytes, cfg.MaxInputBytes),
				RawSnippet: safeSnippet(in.Data),
			})
			continue
		}

		rep, resultMap, extraKeys, errCode, err := ParseReport(in.Data)
		if err != nil {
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
				RawSnippet: safeSnippet(in.Data),
			})
			continue
		}

		canonBytes, _ := json.Marshal(rep)
		canonSum := sha256.Sum256(canonBytes)
		canonHex := hex.EncodeToString(canonSum[:])

		prettyResult, _ := json.MarshalIndent(resultMap, "", "  ")
		fields := extractEvidenceFields(resultMap)
		preview := fields
		if len(preview) > maxPreviewFields {
			preview = preview[:maxPreviewFields]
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
			NormalizedProject: normProject,
			EvidenceFields:    fields,
			PreviewFields:     preview,
			ResultPrettyJSON:  string(prettyResult),
			ResultKeyCount:    len(resultMap),
			ExtraTopKeys:      extraKeys,
			SearchIndex:       buildSearchIndex(rep, source, fields),
		}
		allValid = append(allValid, ingested)
	}

	// Detect duplicates across all valid reports in ingestion order.
	type firstSeen struct {
		sliceIdx     int
		inputIndex   int
		source       string
		canonicalSHA string
	}
	seenByProject := make(map[string]firstSeen)
	var exactDupes, conflictDupes int

	for i := range allValid {
		key := allValid[i].NormalizedProject
		if prev, exists := seenByProject[key]; exists {
			allValid[prev.sliceIdx].HasLaterDuplicate = true
			allValid[i].DuplicateOfIndex = prev.inputIndex
			allValid[i].DuplicateOfSource = prev.source
			if allValid[i].Provenance.CanonicalSHA256 == prev.canonicalSHA {
				allValid[i].DuplicateKind = DuplicateExact
				exactDupes++
			} else {
				allValid[i].DuplicateKind = DuplicateConflict
				conflictDupes++
			}
		} else {
			seenByProject[key] = firstSeen{
				sliceIdx:     i,
				inputIndex:   allValid[i].Provenance.InputIndex,
				source:       allValid[i].Provenance.Source,
				canonicalSHA: allValid[i].Provenance.CanonicalSHA256,
			}
		}
	}

	displayed, skipped := applyDedupePolicy(allValid, cfg.Dedupe)

	// Build deterministic project list and tallies from displayed reports.
	projectSet := make(map[string]struct{}, len(seenByProject))
	for _, r := range allValid {
		projectSet[r.NormalizedProject] = struct{}{}
	}
	projects := make([]string, 0, len(projectSet))
	for p := range projectSet {
		projects = append(projects, p)
	}
	sort.Strings(projects)

	counts := Counts{
		TotalInputs:           len(inputs),
		Valid:                 len(allValid),
		Displayed:             len(displayed),
		UniqueProjects:        len(projects),
		Duplicates:            exactDupes + conflictDupes,
		ExactDuplicates:       exactDupes,
		ConflictingDuplicates: conflictDupes,
		SkippedDuplicates:     len(skipped),
		Invalid:               len(invalid),
	}
	for _, r := range displayed {
		switch r.Report.Status {
		case StatusOK:
			counts.OK++
		case StatusAttention:
			counts.Attention++
		case StatusError:
			counts.Error++
		}
	}

	fleet := computeFleetStatus(counts)

	return DashboardData{
		Title:             cfg.Title,
		Generator:         GeneratorID,
		Schema:            SchemaVersion,
		GeneratedAt:       nowUTC,
		DedupePolicy:      cfg.Dedupe,
		FleetStatus:       fleet,
		Counts:            counts,
		Reports:           displayed,
		SkippedDuplicates: skipped,
		Invalid:           invalid,
		Projects:          projects,
		CSP:               dashboardCSP,
	}
}

func applyDedupePolicy(allValid []IngestedReport, policy DedupePolicy) ([]IngestedReport, []SkippedDuplicate) {
	switch policy {
	case DedupeFirst:
		displayed := make([]IngestedReport, 0, len(allValid))
		var skipped []SkippedDuplicate
		retainedByProject := make(map[string]IngestedReport)
		for _, r := range allValid {
			if retained, exists := retainedByProject[r.NormalizedProject]; exists {
				skipped = append(skipped, SkippedDuplicate{
					Project:         r.Report.Project,
					Status:          r.Report.Status,
					Provenance:      r.Provenance,
					DuplicateKind:   r.DuplicateKind,
					RetainedIndex:   retained.Provenance.InputIndex,
					RetainedSource:  retained.Provenance.Source,
					DedupePolicyHit: DedupeFirst,
				})
				continue
			}
			retainedByProject[r.NormalizedProject] = r
			displayed = append(displayed, r)
		}
		return displayed, skipped

	case DedupeLast:
		lastIndexByProject := make(map[string]int)
		for i, r := range allValid {
			lastIndexByProject[r.NormalizedProject] = i
		}
		displayed := make([]IngestedReport, 0, len(lastIndexByProject))
		var skipped []SkippedDuplicate
		for i, r := range allValid {
			lastIdx := lastIndexByProject[r.NormalizedProject]
			if i != lastIdx {
				retained := allValid[lastIdx]
				kind := DuplicateConflict
				if r.Provenance.CanonicalSHA256 == retained.Provenance.CanonicalSHA256 {
					kind = DuplicateExact
				}
				skipped = append(skipped, SkippedDuplicate{
					Project:         r.Report.Project,
					Status:          r.Report.Status,
					Provenance:      r.Provenance,
					DuplicateKind:   kind,
					RetainedIndex:   retained.Provenance.InputIndex,
					RetainedSource:  retained.Provenance.Source,
					DedupePolicyHit: DedupeLast,
				})
				continue
			}
			// Retained last entry is no longer marked as an active duplicate card.
			r.HasLaterDuplicate = false
			displayed = append(displayed, r)
		}
		return displayed, skipped

	default:
		return allValid, nil
	}
}

func computeFleetStatus(c Counts) FleetStatus {
	if c.Displayed == 0 && c.Invalid == 0 {
		return FleetEmpty
	}
	if c.Error > 0 {
		return FleetError
	}
	if c.Attention > 0 || c.Invalid > 0 || c.ConflictingDuplicates > 0 {
		return FleetAttention
	}
	if c.Displayed == 0 {
		return FleetEmpty
	}
	return FleetOK
}

func extractEvidenceFields(result map[string]any) []EvidenceField {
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
			pretty, err := json.MarshalIndent(typed, "", "  ")
			if err != nil {
				pretty = []byte(fmt.Sprintf("%v", typed))
			}
			summary := summarizeComplex(typed)
			fields = append(fields, EvidenceField{
				Key:        k,
				Value:      string(pretty),
				IsComplex:  true,
				SummaryVal: summary,
			})
		}
	}
	return fields
}

func summarizeComplex(v any) string {
	switch typed := v.(type) {
	case map[string]any:
		if len(typed) == 1 {
			return "{1 key}"
		}
		return fmt.Sprintf("{%d keys}", len(typed))
	case []any:
		if len(typed) == 1 {
			return "[1 item]"
		}
		return fmt.Sprintf("[%d items]", len(typed))
	default:
		return "object"
	}
}

func buildSearchIndex(rep Report, source string, fields []EvidenceField) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(rep.Project))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(string(rep.Status)))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(rep.Summary))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(source))
	for _, f := range fields {
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(f.Key))
		if !f.IsComplex {
			b.WriteByte(' ')
			b.WriteString(strings.ToLower(truncateRunes(f.Value, 128)))
		}
		if b.Len() >= maxSearchIndexRunes {
			break
		}
	}
	return truncateRunes(b.String(), maxSearchIndexRunes)
}

func safeSnippet(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	truncated := false
	raw := data
	if len(raw) > maxSnippetBytes {
		raw = raw[:maxSnippetBytes]
		truncated = true
	}
	s := strings.ToValidUTF8(string(raw), "\uFFFD")
	if truncated {
		s += "… (truncated)"
	}
	return s
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes]) + "…"
}
