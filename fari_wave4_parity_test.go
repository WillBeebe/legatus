package legatus

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/legatus/internal/faricli"
	"github.com/WillBeebe/legatus/internal/fariingest"
	"github.com/WillBeebe/legatus/internal/farirepro"
)

var refHTMLNoQuotes = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

var canonicalVerdictSet = map[string]bool{
	VerdictReproduced:     true,
	VerdictSignedMismatch: true,
	VerdictUnverifiable:   true,
	VerdictUnavailable:    true,
	VerdictInconclusive:   true,
	VerdictStale:          true,
	VerdictExpired:        true,
	VerdictRevoked:        true,
}

func TestLegatusWave4FariBoundariesAndParity(t *testing.T) {
	// 1. UTF-8 clamping & rune truncation without splitting multi-byte scalars.
	invalid := string([]byte{'a', 0xff, 'b', 0xfe, 'c'})
	if out := fitF5UTF8(invalid, 64); !utf8.ValidString(out) {
		t.Fatalf("fitF5UTF8 produced invalid UTF-8: %q", out)
	}
	multi := strings.Repeat("界", 20)
	clamped := fitF5UTF8(multi, 10)
	if !utf8.ValidString(clamped) || len(clamped) != 9 {
		t.Fatalf("unexpected multi-byte UTF-8 clamp len=%d valid=%v", len(clamped), utf8.ValidString(clamped))
	}
	if got := truncateRunes("🚀🌟✨🎉", 2); got != "🚀🌟…" {
		t.Fatalf("truncateRunes unexpected: %q", got)
	}

	// 2. Non-ASCII HTML escaping (no quotes) & cap (4096) vs cap+1 (4097).
	utf8Input := `catēna — isn’t <a&"b"> 日本語 🚀`
	wantEsc := refHTMLNoQuotes.Replace(utf8Input)
	if esc, err := faricli.TryLegatusSiteEscapeHtmlNoQuotes(utf8Input); err != nil || esc != wantEsc {
		t.Fatalf("TryLegatusSiteEscapeHtmlNoQuotes(%q) = %q err=%v, want %q", utf8Input, esc, err, wantEsc)
	}
	if _, err := faricli.TryLegatusSiteEscapeHtmlNoQuotes(strings.Repeat("a", 4096)); err != nil {
		t.Fatalf("cap 4096 rejected: %v", err)
	}
	if _, err := faricli.TryLegatusSiteEscapeHtmlNoQuotes(strings.Repeat("a", 4097)); err == nil {
		t.Fatal("expected cap+1 (4097 bytes) rejection in TryLegatusSiteEscapeHtmlNoQuotes")
	}

	// 3. All 8 canonical verdicts across every extractor — revoked + verified:true MUST stay revoked!
	for _, want := range AllReproductionVerdicts {
		upper := "  " + strings.ToUpper(want) + "  "
		if got := normalizeVerdict(upper); got != want {
			t.Fatalf("normalizeVerdict(%q) = %q, want %q", upper, got, want)
		}
		sv := parseSingleVerifyMap(
			map[string]any{"verdict": want, "verified": true},
			map[string]any{"artifact_name": "bin", "signer_id": "s1"},
			ReproductionRecord{},
		)
		if sv.Verdict != want {
			t.Fatalf("parseSingleVerifyMap(verdict=%q, verified=true) = %q, want %q", want, sv.Verdict, want)
		}
		tq := parseTestisQuorumMap(map[string]any{"verdict": upper, "request_id": "req-1"}, ReproductionRecord{})
		if tq.Verdict != want || tq.ReportKind != SchemaTestisQuorumResult {
			t.Fatalf("parseTestisQuorumMap(%q): verdict=%q kind=%q", want, tq.Verdict, tq.ReportKind)
		}
		nr := parseNectereReceiptMap(map[string]any{"verdict": upper, "task_name": "task-1"}, ReproductionRecord{})
		if nr.Verdict != want || nr.ReportKind != SchemaNectereReceipt {
			t.Fatalf("parseNectereReceiptMap(%q): verdict=%q kind=%q", want, nr.Verdict, nr.ReportKind)
		}
	}
	// Non-canonical aliases must not silently remap to canonical verdicts.
	for _, nonCanon := range []string{"passed", "ok", "verified", "mismatch", "pending", "unknown"} {
		if got := normalizeVerdict(nonCanon); got != "" {
			t.Fatalf("normalizeVerdict(%q) = %q, want empty", nonCanon, got)
		}
		tq := parseTestisQuorumMap(map[string]any{"verdict": nonCanon}, ReproductionRecord{})
		if tq.Verdict != "" {
			t.Fatalf("parseTestisQuorumMap(%q) accepted non-canonical verdict %q", nonCanon, tq.Verdict)
		}
	}

	// 4. >256 valid reports in Ingest (cap+1 = 260) across keep/first/last policies — zero panic!
	inputs260 := make([]Input, 260)
	for i := range inputs260 {
		proj := fmt.Sprintf("proj-%03d", i)
		if i == 259 {
			proj = "proj-000" // deliberate conflict duplicate on last item
		}
		status := "ok"
		if i%3 == 1 {
			status = "attention"
		} else if i%3 == 2 {
			status = "error"
		}
		raw, _ := json.Marshal(map[string]any{
			"schema":  SchemaVersion,
			"project": proj,
			"status":  status,
			"summary": fmt.Sprintf("summary %d", i),
			"result":  map[string]any{"idx": i},
		})
		inputs260[i] = Input{Source: fmt.Sprintf("r-%03d.json", i), Data: raw}
	}
	for _, pol := range []DedupePolicy{DedupeKeep, DedupeFirst, DedupeLast} {
		d := Ingest(inputs260, Options{Dedupe: pol, SkipFormatting: true})
		if d.Counts.Valid != 260 || d.Counts.UniqueProjects != 259 || d.Counts.ConflictingDuplicates != 1 {
			t.Fatalf("Ingest(260, %s) unexpected counts: %+v", pol, d.Counts)
		}
		if pol == DedupeKeep && d.Counts.Displayed != 260 {
			t.Fatalf("Ingest(260, keep) displayed=%d want 260", d.Counts.Displayed)
		}
		if pol != DedupeKeep && (d.Counts.Displayed != 259 || d.Counts.SkippedDuplicates != 1) {
			t.Fatalf("Ingest(260, %s) displayed=%d skipped=%d", pol, d.Counts.Displayed, d.Counts.SkippedDuplicates)
		}
	}

	// 5. >256 byte (350B) -out path in render summary — zero panic, cap 4096 vs 4097!
	longOut := "/" + strings.Repeat("dir/", 85) + "dash.html"
	if line, err := faricli.TryLegatusCliFormatRenderSummary(longOut, 1234, 1, 1, 0, 0, 0, 0, 0, "ok"); err != nil || !strings.Contains(line, longOut) {
		t.Fatalf("350B out path failed: err=%v line=%q", err, line)
	}
	if _, err := faricli.TryLegatusCliFormatRenderSummary(strings.Repeat("a", 4097), 1, 1, 1, 0, 0, 0, 0, 0, "ok"); err == nil {
		t.Fatal("expected 4097B out path to fail cap")
	}

	// 6. >64 verification map entries (65 entries) — must NOT fail open to VerificationUnsigned!
	rawDigest := strings.Repeat("a", 64)
	otherDigest := strings.Repeat("b", 64)
	srcEntries := make([]ReportVerification, 65)
	for i := range 64 {
		srcEntries[i] = ReportVerification{Source: "report.json", State: VerificationCurrent, ReportSHA256: ""}
	}
	srcEntries[64] = ReportVerification{Source: "report.json", State: VerificationCurrent, ReportSHA256: otherDigest}
	idx65 := indexVerificationMaps([]VerificationMap{{Schema: VerificationMapSchema, Entries: srcEntries}})
	resVer := resolveReportVerification(Input{Source: "report.json"}, rawDigest, 100, "report.json", idx65)
	if resVer.State != VerificationInvalid || resVer.FailureCode != "digest_mismatch" {
		t.Fatalf("65 source verification entries failed open: got %+v", resVer)
	}
	digEntries := make([]ReportVerification, 65)
	for i := range 65 {
		pkt := "pkt-1"
		if i == 64 {
			pkt = "pkt-conflict"
		}
		digEntries[i] = ReportVerification{Source: "report.json", State: VerificationCurrent, PacketID: pkt, ReportSHA256: rawDigest, ReportSize: 100}
	}
	idxDig65 := indexVerificationMaps([]VerificationMap{{Schema: VerificationMapSchema, Entries: digEntries}})
	resDig := resolveReportVerification(Input{Source: "report.json"}, rawDigest, 100, "report.json", idxDig65)
	if resDig.State != VerificationInvalid || resDig.FailureCode != "conflict" {
		t.Fatalf("65 digest verification entries missed conflict: got %+v", resDig)
	}

	// 7. >256 reproductions in BuildHistoricalComparisons — zero silent nil loss!
	baseTime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	repros260 := make([]ReproductionRecord, 260)
	for i := range repros260 {
		repros260[i] = ReproductionRecord{
			Source:         fmt.Sprintf("s-%03d.json", i),
			ArtifactName:   "shared-bin",
			SourceRevision: "rev-1",
			Verdict:        VerdictReproduced,
			ArtifactSHA256: rawDigest,
			TimestampUTC:   baseTime.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
			InputIndex:     i + 1,
		}
	}
	repros260[259].Verdict = VerdictSignedMismatch
	repros260[259].ArtifactSHA256 = otherDigest
	comps := BuildHistoricalComparisons(repros260)
	if len(comps) != 1 || comps[0].RunCount != 260 || !comps[0].DigestFlip || comps[0].DigestFlipCount != 1 || !comps[0].StateRegression {
		t.Fatalf("BuildHistoricalComparisons(260 runs) failed: %+v", comps)
	}

	// 8. 513-1024B search field value + >128 fields must NOT drop status/signer/fields!
	longVal := "prefixmarker-" + strings.Repeat("v", 700)
	fields140 := make([]EvidenceField, 140)
	fields140[0] = EvidenceField{Key: "big_field", Value: longVal, IsComplex: false}
	for i := 1; i < 140; i++ {
		fields140[i] = EvidenceField{Key: fmt.Sprintf("k%03d", i), Value: "val", IsComplex: false}
	}
	sIdx := buildSearchIndex(
		Report{Project: "ProjA", Status: StatusAttention, Summary: "check"},
		"src.json",
		ReportVerification{State: VerificationCurrent, SignerID: "signer-alice"},
		fields140,
	)
	for _, wantTok := range []string{"proja", "attention", "signer-alice", "big_field", "prefixmarker-", "k139"} {
		if !strings.Contains(sIdx, wantTok) {
			t.Fatalf("searchIndex dropped %q: %q", wantTok, sIdx)
		}
	}

	// 9. >32KB JSON unpaired surrogate detection including chunk-boundary straddle.
	pad := strings.Repeat("x", 32764)
	validStraddle := []byte(`{"s":"` + pad + `\uD83D\uDE00"}`)
	if hasUnpairedSurrogateEscape(validStraddle) {
		t.Fatal("valid surrogate pair across 32KB chunk boundary wrongly flagged")
	}
	badStraddle := []byte(`{"s":"` + pad + `\uD83D"}`)
	if !hasUnpairedSurrogateEscape(badStraddle) {
		t.Fatal("unpaired surrogate across 32KB chunk boundary missed")
	}
	badFar := []byte(`{"s":"` + strings.Repeat("a", 36000) + `\uD800"}`)
	if !hasUnpairedSurrogateEscape(badFar) {
		t.Fatal("unpaired surrogate at byte 36000 missed")
	}

	// 10. Non-finite floats & fractional floats rejected cleanly by asInt.
	for _, v := range []any{math.NaN(), math.Inf(1), math.Inf(-1), 1.5, "12", nil} {
		if n, ok := asInt(v); ok {
			t.Fatalf("asInt(%v) should fail, got %d", v, n)
		}
	}
	if n, ok := asInt(42.0); !ok || n != 42 {
		t.Fatalf("asInt(42.0) = %d, %v", n, ok)
	}

	// 11. Reserved key & path conflict checks.
	if _, err := fariingest.TryIngestIsReservedEnvelopeKey(strings.Repeat("k", 65)); err == nil {
		t.Fatal("expected TryIngestIsReservedEnvelopeKey to reject >64B key")
	}
	if v, err := faricli.TryLegatusCliCheckPathConflicts(
		[]faricli.PathCheckPairF5{{Label: "-out", Raw: "/tmp/A", Canon: "/tmp/A"}},
		[]faricli.PathCheckPairF5{{Label: "input", Raw: "/tmp/a", Canon: "/tmp/a"}},
		"darwin",
	); err != nil || v.ExitCode != 1 {
		t.Fatalf("expected darwin case-insensitive conflict, got %+v err=%v", v, err)
	}

	// 12. Security (#186 #1): validateCapsuleRelPath MUST fail closed past 512B (no truncation past ../../)!
	valid512 := strings.Repeat("a/", 255) + "bb"
	if len(valid512) != 512 {
		t.Fatalf("setup len=%d", len(valid512))
	}
	if err := validateCapsuleRelPath(valid512); err != nil {
		t.Fatalf("valid 512B capsule path rejected: %v", err)
	}
	if err := validateCapsuleRelPath(valid512 + "x"); err == nil {
		t.Fatal("513B capsule path (cap+1) MUST fail closed")
	}
	traversal520 := strings.Repeat("a/", 255) + "aa/../../x"
	if err := validateCapsuleRelPath(traversal520); err == nil {
		t.Fatal("520B traversal capsule path MUST fail closed")
	}
	if _, err := farirepro.TryReproValidateCapsuleEntryStep(farirepro.CapsuleEntryCheckIn{
		Path: traversal520, Sha256: rawDigest, Size: 1,
	}, false, "", "full"); err == nil {
		t.Fatal("over-cap manifest entry path MUST fail closed")
	}

	// 13. No silent data loss (#186 #2): 1500B summary, 70 attestation claims, 70 env map keys, claim #69 drift!
	longSummary := strings.Repeat("S", 1480) + " TAILWORD_1500 École"
	claims70 := make([]any, 70)
	envMap70 := make(map[string]any, 70)
	for i := 0; i < 70; i++ {
		k := fmt.Sprintf("k%02d", i)
		v := fmt.Sprintf("val%02d", i)
		claims70[i] = map[string]any{"key": k, "value": v}
		envMap70[k] = v
	}
	attPayload := map[string]any{
		"verdict": "reproduced",
		"verified": true,
		"attestation": map[string]any{
			"artifact_name": "big-app", "artifact_sha256": rawDigest, "source_revision": "rev-70",
			"signer_id": "signer-1",
			"method_evidence": map[string]any{"environment_claims": claims70},
		},
	}
	recsAtt := ExtractReproductionsFromReport(IngestedReport{
		Report: Report{Project: "speculum", Status: StatusOK, Summary: longSummary},
		Provenance: Provenance{Source: "att.json"},
	}, attPayload, baseTime)
	if len(recsAtt) != 1 {
		t.Fatalf("expected 1 attestation repro, got %d", len(recsAtt))
	}
	if recsAtt[0].Summary != longSummary {
		t.Fatalf("1500B summary truncated: got len=%d want len=%d", len(recsAtt[0].Summary), len(longSummary))
	}
	if gotClaims := strings.Split(recsAtt[0].EnvironmentSummary, " · "); len(gotClaims) != 70 || !strings.Contains(recsAtt[0].EnvironmentSummary, "k69=val69") {
		t.Fatalf("70 attestation claims truncated: got count=%d len=%d", len(gotClaims), len(recsAtt[0].EnvironmentSummary))
	}
	// Check Unicode search ("école") AND >1024B summary tail word in reproduction SearchIndex!
	if !strings.Contains(recsAtt[0].SearchIndex, "école") || !strings.Contains(recsAtt[0].SearchIndex, "tailword_1500") || !strings.Contains(recsAtt[0].SearchIndex, "k69=val69") {
		t.Fatalf("repro SearchIndex missing Unicode/tail/claim69: len=%d", len(recsAtt[0].SearchIndex))
	}
	// Check 70-key environment map preservation.
	envRec := ReproductionRecord{Project: "speculum", Verdict: VerdictReproduced, ArtifactName: "env-app"}
	extractEnvMap(envMap70, &envRec)
	if gotEnv := strings.Split(envRec.EnvironmentSummary, " · "); len(gotEnv) != 70 || !strings.Contains(envRec.EnvironmentSummary, "k69=val69") {
		t.Fatalf("70 env map keys truncated: got count=%d len=%d", len(gotEnv), len(envRec.EnvironmentSummary))
	}
	// Check BuildHistoricalComparisons detects change in claim #69 (>512B into EnvironmentSummary)!
	runA := recsAtt[0]
	runA.TimestampUTC = baseTime.Format(time.RFC3339)
	runB := recsAtt[0]
	runB.TimestampUTC = baseTime.Add(time.Hour).Format(time.RFC3339)
	runB.EnvironmentSummary = strings.Replace(runA.EnvironmentSummary, "k69=val69", "k69=CHANGED", 1)
	hc70 := BuildHistoricalComparisons([]ReproductionRecord{runA, runB})
	if len(hc70) != 1 || !hc70[0].EnvironmentChanged || !strings.Contains(hc70[0].LatestEnvironment, "k69=CHANGED") || !strings.Contains(hc70[0].PreviousEnvironment, "k69=val69") {
		t.Fatalf("BuildHistoricalComparisons missed claim #69 drift or truncated env: %+v", hc70)
	}
	if hc70[0].Records[1].Summary != longSummary {
		t.Fatalf("BuildHistoricalComparisons truncated run summary: got %d want %d", len(hc70[0].Records[1].Summary), len(longSummary))
	}

	// 14. Unicode search ("École") & >1024B summary in report buildSearchIndex (#186 #5, #185 #1).
	uniIdx := buildSearchIndex(
		Report{Project: "ÉcoleProj", Status: StatusOK, Summary: longSummary},
		"src-é.json",
		ReportVerification{State: VerificationCurrent},
		[]EvidenceField{{Key: "ÉcoleKey", Value: "ÜBERVAL"}},
	)
	for _, wantTok := range []string{"écoleproj", "tailword_1500", "école", "écolekey", "überval"} {
		if !strings.Contains(uniIdx, wantTok) {
			t.Fatalf("report buildSearchIndex missing %q", wantTok)
		}
	}

	// 15. MaxPrettyBytes > 32768 (65536) on ~40KB JSON + exact json.Indent parity (#185 #4).
	bigObj := make(map[string]any, 400)
	for i := 0; i < 400; i++ {
		bigObj[fmt.Sprintf("field_%03d", i)] = strings.Repeat("a", 70)
	}
	bigCompact, _ := json.Marshal(bigObj)
	if len(bigCompact) <= 32768 {
		t.Fatalf("setup bigCompact=%d <= 32768", len(bigCompact))
	}
	gotPretty := formatJSONBytesBounded(bigCompact, 65536)
	var wantIndent bytes.Buffer
	if err := json.Indent(&wantIndent, bigCompact, "", "  "); err != nil {
		t.Fatal(err)
	}
	if gotPretty != wantIndent.String() {
		t.Fatalf("formatJSONBytesBounded(>32KB, max=65536) mismatch: got len=%d want len=%d", len(gotPretty), wantIndent.Len())
	}
	if tinyPretty := formatJSONBytesBounded(bigCompact, len(bigCompact)+5); tinyPretty != string(bigCompact) {
		t.Fatalf("formatJSONBytesBounded should abort to compact on overflow")
	}

	// 16. >512B repro row keeps quorum, independence, disclosure (#185 #3).
	longRow, rerr := faricli.TryLegatusCliFormatReproRow(faricli.ReproRowInF5{
		VerdictLabel: "REPRODUCED", DisplayTarget: strings.Repeat("t", 300), Method: "byte",
		Source: strings.Repeat("s", 300), HasQuorum: true, QuorumK: 2, QuorumN: 3,
		IndependenceBadge: "Independent (2 ops)", DisclosureBadge: "Disclosure: Full",
	})
	if rerr != nil || !strings.Contains(longRow, "quorum=2/3") || !strings.Contains(longRow, "Independent (2 ops)") || !strings.Contains(longRow, "Disclosure: Full") {
		t.Fatalf(">512B repro row dropped trailing badges: err=%v row=%q", rerr, longRow)
	}

	// 17. Seq<Utf8> item_size / item_size+1 validation (proves emitgo shared validator fix).
	for _, n := range []int{128, 129, 256} {
		s := strings.Repeat("z", n)
		if got, uerr := farirepro.TryReproUniqueSorted256([]string{s}); uerr != nil || len(got) != 1 || got[0] != s {
			t.Fatalf("TryReproUniqueSorted256 len %d failed: %v err=%v", n, got, uerr)
		}
		if _, ierr := farirepro.TryReproComputeIndependence([]string{s}, 2, 2, 2, 2, 2, 2, "reproduced", 2, 2); ierr != nil {
			t.Fatalf("TryReproComputeIndependence len %d failed: %v", n, ierr)
		}
	}
	if _, uerr := farirepro.TryReproUniqueSorted256([]string{strings.Repeat("z", 257)}); uerr == nil {
		t.Fatal("TryReproUniqueSorted256 len 257 (cap+1) should fail")
	}
	if _, serr := fariingest.TryIngestSearchIndexAppendTokens("", []string{strings.Repeat("a", 1024)}); serr != nil {
		t.Fatalf("TryIngestSearchIndexAppendTokens 1024B should pass: %v", serr)
	}
	if _, serr := fariingest.TryIngestSearchIndexAppendTokens("", []string{strings.Repeat("a", 1025)}); serr == nil {
		t.Fatal("TryIngestSearchIndexAppendTokens 1025B (cap+1) should fail")
	}
}

func FuzzLegatusFariParity(f *testing.F) {
	for _, s := range []string{
		"",
		"reproduced",
		"revoked",
		`{"a":"\uD800"}`,
		"../bad",
		"catēna — isn’t <world> & 界",
		strings.Repeat("A", 512),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u := fitF5UTF8(s, 256)
		if !utf8.ValidString(u) || len(u) > 256 {
			t.Fatalf("fitF5UTF8 invariant violated: len=%d valid=%v", len(u), utf8.ValidString(u))
		}
		// Non-circular oracle for HTML escaping (no quotes).
		u4096 := fitF5UTF8(s, 4096)
		esc, err := faricli.TryLegatusSiteEscapeHtmlNoQuotes(u4096)
		if err != nil {
			t.Fatalf("TryLegatusSiteEscapeHtmlNoQuotes failed on valid UTF-8: %v", err)
		}
		if want := refHTMLNoQuotes.Replace(u4096); esc != want {
			t.Fatalf("HTML no-quotes escape mismatch on %q: got %q want %q", u4096, esc, want)
		}
		// Non-circular oracle for canonical 8-state verdict normalization.
		gotV := normalizeVerdict(s)
		wantV := ""
		if lo := strings.ToLower(strings.TrimSpace(s)); canonicalVerdictSet[lo] {
			wantV = lo
		}
		if gotV != wantV {
			t.Fatalf("normalizeVerdict(%q) = %q, want %q", s, gotV, wantV)
		}
		// Non-circular oracle for reserved envelope key.
		if len(u) <= 64 {
			gotRes, rerr := fariingest.TryIngestIsReservedEnvelopeKey(u)
			if rerr != nil {
				t.Fatalf("TryIngestIsReservedEnvelopeKey err=%v", rerr)
			}
			wantRes := u == "schema" || u == "project" || u == "status" || u == "summary" || u == "result"
			if gotRes != wantRes {
				t.Fatalf("reserved key mismatch for %q: got %v want %v", u, gotRes, wantRes)
			}
		}
		_ = hasUnpairedSurrogateEscape([]byte(s))
	})
}
