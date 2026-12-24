package legatus

import (
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/legatus/internal/faricli"
	"github.com/WillBeebe/legatus/internal/farirepro"
)

// ExtractReproductionsFromReport inspects a validated agent-report/v1 report and
// returns zero or more normalized ReproductionRecord entries when the report
// carries Speculum, Testis quorum, Nectere receipt, or capsule evidence.
func ExtractReproductionsFromReport(rep IngestedReport, resultMap map[string]any, now time.Time) []ReproductionRecord {
	if len(resultMap) == 0 {
		return nil
	}
	proj := strings.ToLower(strings.TrimSpace(rep.Report.Project))
	base := ReproductionRecord{
		Source:     rep.Provenance.Source,
		Project:    rep.Report.Project,
		IngestedAt: rep.Provenance.IngestedAt,
		Summary:    rep.Report.Summary,
		InputIndex: rep.Provenance.InputIndex,
	}

	// 1. speculum demo embeds both reproduced_case and mismatch_case comparison reports.
	var demoRecords []ReproductionRecord
	for _, key := range []string{"reproduced_case", "mismatch_case"} {
		if sub, ok := asMap(resultMap[key]); ok {
			if rec, ok := extractFromObject(sub, base, now); ok {
				if rec.Summary == "" {
					rec.Summary = rep.Report.Summary
				}
				demoRecords = append(demoRecords, rec)
			}
		}
	}
	if len(demoRecords) > 0 {
		return demoRecords
	}

	// 2. Direct extraction from resultMap (explicit schema or recognized Speculum/Testis/Nectere structure).
	if rec, ok := extractFromObject(resultMap, base, now); ok {
		return []ReproductionRecord{rec}
	}

	// 3. Common wrapper keys used by CLI commands and ecosystem reports.
	for _, key := range []string{"quorum_report", "comparison", "comparison_report", "capsule", "manifest", "receipt", "reproduction", "report"} {
		if sub, ok := asMap(resultMap[key]); ok {
			if rec, ok := extractFromObject(sub, base, now); ok {
				enrichFromWrapper(resultMap, &rec)
				finalizeReproductionRecord(&rec, now)
				return []ReproductionRecord{rec}
			}
		}
	}

	// 4. Legacy speculum agent-report/v1 format (e.g. fixtures/03-speculum-error.json).
	if proj == "speculum" {
		if rec, ok := extractLegacySpeculum(resultMap, base, rep.Report.Status, now); ok {
			return []ReproductionRecord{rec}
		}
	}
	return nil
}

// extractFromObject parses a known Speculum/Testis/Nectere JSON object into a ReproductionRecord.
func extractFromObject(m map[string]any, base ReproductionRecord, now time.Time) (ReproductionRecord, bool) {
	if len(m) == 0 {
		return ReproductionRecord{}, false
	}
	proj := strings.ToLower(strings.TrimSpace(base.Project))
	manifestMap, hasManifest := asMap(m["manifest"])
	attMap, hasAtt := asMap(m["attestation"])
	_, hasVerified := asBool(m["verified"])
	_, hasK := asInt(m["k"])
	_, hasN := asInt(m["n"])
	route, err := faricli.TryLegatusExtractRouteKind(faricli.SchemaDispatchInF5{
		Schema:            fitF5UTF8(strings.TrimSpace(asString(m["schema"])), 128),
		Project:           fitF5UTF8(proj, 128),
		HasManifest:       hasManifest,
		ManifestSchema:    fitF5UTF8(strings.TrimSpace(asString(manifestMap["schema"])), 128),
		ManifestCapsuleId: fitF5UTF8(asString(manifestMap["capsule_id"]), 128),
		ManifestTreeSha:   fitF5UTF8(asString(manifestMap["tree_sha256"]), 128),
		HasVerifiedAtt:    hasVerified && hasAtt,
		ValidVerdict:      normalizeVerdict(asString(m["verdict"])) != "",
		HasK:              hasK,
		HasN:              hasN,
		HasReqId:          asString(m["request_id"]) != "",
		HasBuildersOrOps:  m["builders"] != nil || m["distinct_operators"] != nil,
		HasAttPair:        m["attestation_a"] != nil || m["attestation_b"] != nil,
		HasCapsuleMeta:    asString(m["capsule_sha256"]) != "" || asString(m["capsule_id"]) != "",
	})
	if err != nil {
		return ReproductionRecord{}, false
	}
	switch route {
	case "comparison":
		rec := parseComparisonMap(m, base)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	case "quorum":
		rec := parseQuorumMap(m, base)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	case "capsule":
		rec := parseCapsuleManifestMap(m, base)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	case "wrapped_capsule":
		rec := parseCapsuleManifestMap(manifestMap, base)
		enrichFromWrapper(m, &rec)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	case "nectere_receipt":
		rec := parseNectereReceiptMap(m, base)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	case "testis_quorum":
		rec := parseTestisQuorumMap(m, base)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	case "attest_env":
		if rec, ok := parseAttestationEnvelopeMap(m, base); ok {
			finalizeReproductionRecord(&rec, now)
			return rec, true
		}
	case "exec_result":
		if rec, ok := parseExecutionResultMap(m, base); ok {
			finalizeReproductionRecord(&rec, now)
			return rec, true
		}
	case "single_verify":
		rec := parseSingleVerifyMap(m, attMap, base)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	case "generic_verdict":
		rec := parseGenericVerdictMap(m, base)
		finalizeReproductionRecord(&rec, now)
		return rec, true
	}
	return ReproductionRecord{}, false
}

func toCompStateF5(rec ReproductionRecord) faricli.CompStateF5 {
	return faricli.CompStateF5{
		ArtifactName: fitF5UTF8(rec.ArtifactName, 256), ArtifactSha256: fitF5UTF8(rec.ArtifactSHA256, 128),
		SecondarySha256: fitF5UTF8(rec.SecondarySHA256, 128), SourceRevision: fitF5UTF8(rec.SourceRevision, 256),
		RecipeDigest: fitF5UTF8(rec.RecipeDigest, 128), Method: fitF5UTF8(rec.Method, 128),
		MethodPolicySha256: fitF5UTF8(rec.MethodPolicySHA256, 128), TimestampUtc: fitF5UTF8(rec.TimestampUTC, 64),
		ExpiresAtUtc: fitF5UTF8(rec.ExpiresAtUTC, 64), EnvSummary: fitF5UTF8(rec.EnvironmentSummary, 512),
	}
}

func applyCompStateF5(rec *ReproductionRecord, st faricli.CompStateF5) {
	rec.ArtifactName, rec.ArtifactSHA256, rec.SecondarySHA256 = st.ArtifactName, st.ArtifactSha256, st.SecondarySha256
	rec.SourceRevision, rec.RecipeDigest = st.SourceRevision, st.RecipeDigest
	rec.Method, rec.MethodPolicySHA256 = st.Method, st.MethodPolicySha256
	rec.TimestampUTC, rec.ExpiresAtUTC = st.TimestampUtc, st.ExpiresAtUtc
	if rec.EnvironmentSummary == "" && st.EnvSummary != "" {
		rec.EnvironmentSummary = st.EnvSummary
	}
}

func attFieldsFromMap(idx int, att map[string]any, iso string) faricli.AttFieldsInF5 {
	return faricli.AttFieldsInF5{
		Idx: int64(idx), ArtifactName: fitF5UTF8(asString(att["artifact_name"]), 256),
		ArtifactSha256: fitF5UTF8(asString(att["artifact_sha256"]), 128), SourceRevision: fitF5UTF8(asString(att["source_revision"]), 256),
		RecipeDigest: fitF5UTF8(asString(att["recipe_digest"]), 128), Method: fitF5UTF8(asString(att["method"]), 128),
		MethodPolicySha256: fitF5UTF8(asString(att["method_policy_sha256"]), 128), TimestampUtc: fitF5UTF8(asString(att["timestamp_utc"]), 64),
		ExpiresAtUtc: fitF5UTF8(asString(att["expires_at_utc"]), 64), IsolationDomain: fitF5UTF8(iso, 128),
	}
}

func parseComparisonMap(m map[string]any, base ReproductionRecord) ReproductionRecord {
	rec := base
	rec.ReportKind = SchemaSpeculumComparison
	if rec.Project == "" {
		rec.Project = "speculum"
	}
	if v := normalizeVerdict(asString(m["verdict"])); v != "" {
		rec.Verdict = v
	}
	rec.Method = firstNonEmpty(asString(m["method"]), "byte")
	rec.MethodPolicySHA256 = asString(m["method_policy_sha256"])
	rec.SourceRevision = firstNonEmpty(asString(m["source_revision"]), asString(m["expected_source_revision"]))
	rec.RecipeDigest = firstNonEmpty(asString(m["recipe_digest"]), asString(m["expected_recipe_digest"]))
	rec.TimestampUTC = firstNonEmpty(asString(m["evaluated_at_utc"]), asString(m["timestamp_utc"]))
	rec.CapsuleSHA256 = asString(m["capsule_sha256"])
	if s := asString(m["summary"]); s != "" {
		rec.Summary = s
	}

	signers, ops, hosts := make(map[string]struct{}), make(map[string]struct{}), make(map[string]struct{})
	st := toCompStateF5(rec)
	attA, _ := asMap(m["attestation_a"])
	attB, _ := asMap(m["attestation_b"])
	for idx, att := range []map[string]any{attA, attB} {
		if att == nil {
			continue
		}
		if next, err := faricli.TryLegatusExtractMergeAttIntoComp(st, attFieldsFromMap(idx, att, ""), false); err == nil {
			st = next
		}
		if sid := asString(att["signer_id"]); sid != "" {
			signers[sid] = struct{}{}
		}
		if op := asString(att["operator_id"]); op != "" {
			ops[op] = struct{}{}
		}
		if host := asString(att["host_id"]); host != "" {
			hosts[host] = struct{}{}
		}
		applyCompStateF5(&rec, st)
		extractEnvFromAttestation(att, &rec)
		st = toCompStateF5(rec)
	}
	if mismatch, ok := asMap(m["signed_mismatch"]); ok {
		if next, err := faricli.TryLegatusExtractMergeCompMismatch(
			st, fitF5UTF8(asString(mismatch["artifact_name"]), 256),
			fitF5UTF8(asString(mismatch["artifact_sha256_a"]), 128), fitF5UTF8(asString(mismatch["artifact_sha256_b"]), 128),
			fitF5UTF8(asString(mismatch["source_revision"]), 256), fitF5UTF8(asString(mismatch["recipe_digest"]), 128),
		); err == nil {
			st = next
		}
		if sa := asString(mismatch["signer_a"]); sa != "" {
			signers[sa] = struct{}{}
		}
		if sb := asString(mismatch["signer_b"]); sb != "" {
			signers[sb] = struct{}{}
		}
	}
	applyCompStateF5(&rec, st)
	rec.Signers = sortedKeys(signers)
	dsVal, hasDS := asBool(m["distinct_signers"])
	dopsVal, hasDops := asInt(m["distinct_operators"])
	dhostsVal, hasDhosts := asInt(m["distinct_hosts"])
	if cnts, err := faricli.TryLegatusExtractFinalizeCompCounts(
		int64(len(rec.Signers)), int64(len(ops)), int64(len(hosts)),
		hasDS, dsVal, hasDops, int64(dopsVal), hasDhosts, int64(dhostsVal),
		int64(rec.DistinctOperators), int64(rec.DistinctHosts), false,
	); err == nil {
		rec.DistinctSigners, rec.DistinctOperators, rec.DistinctHosts = int(cnts.F0), int(cnts.F1), int(cnts.F2)
	}
	extractEnvFromObject(m, &rec)
	rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(m["issues"]))
	return rec
}

func parseQuorumMap(m map[string]any, base ReproductionRecord) ReproductionRecord {
	rec := base
	rec.ReportKind = SchemaSpeculumQuorum
	if rec.Project == "" {
		rec.Project = "speculum"
	}
	if v := normalizeVerdict(asString(m["verdict"])); v != "" {
		rec.Verdict = v
	}
	if s := asString(m["summary"]); s != "" {
		rec.Summary = s
	}
	rec.Method = firstNonEmpty(asString(m["method"]), "byte")
	rec.MethodPolicySHA256 = asString(m["method_policy_sha256"])
	if k, ok := asInt(m["k"]); ok {
		rec.QuorumK = k
	}
	if n, ok := asInt(m["n"]); ok {
		rec.QuorumN = n
	}
	if vc, ok := asInt(m["valid_count"]); ok {
		rec.ValidCount = vc
	}
	if ac, ok := asInt(m["agreeing_count"]); ok {
		rec.AgreeingCount = ac
	}
	if dops, ok := asInt(m["distinct_operators"]); ok {
		rec.DistinctOperators = dops
	}
	if dhosts, ok := asInt(m["distinct_hosts"]); ok {
		rec.DistinctHosts = dhosts
	}
	if mops, ok := asInt(m["min_distinct_operators"]); ok {
		rec.MinDistinctOperators = mops
	}
	if mhosts, ok := asInt(m["min_distinct_hosts"]); ok {
		rec.MinDistinctHosts = mhosts
	}
	rec.SourceRevision = asString(m["source_revision"])
	rec.RecipeDigest = asString(m["recipe_digest"])
	rec.ArtifactName = firstNonEmpty(asString(m["artifact_name"]), asString(m["artifact"]))
	rec.ArtifactSHA256 = firstNonEmpty(asString(m["agreed_artifact_sha256"]), asString(m["artifact_sha256"]))
	rec.CapsuleSHA256 = asString(m["capsule_sha256"])
	rec.TimestampUTC = firstNonEmpty(asString(m["evaluated_at_utc"]), asString(m["timestamp_utc"]))
	rec.ExpiresAtUTC = asString(m["expires_at_utc"])

	signers, ops, hosts := make(map[string]struct{}), make(map[string]struct{}), make(map[string]struct{})
	st := toCompStateF5(rec)
	if builders, ok := m["builders"].([]any); ok {
		for _, item := range builders {
			bm, ok := asMap(item)
			if !ok {
				continue
			}
			if op := asString(bm["operator_id"]); op != "" {
				ops[op] = struct{}{}
			}
			if host := asString(bm["host_id"]); host != "" {
				hosts[host] = struct{}{}
			}
			att, _ := asMap(bm["attestation"])
			if next, err := faricli.TryLegatusExtractMergeAttIntoComp(st, attFieldsFromMap(1, att, asString(bm["isolation_domain"])), true); err == nil {
				st = next
			}
			applyCompStateF5(&rec, st)
			if att != nil {
				if sid := asString(att["signer_id"]); sid != "" {
					signers[sid] = struct{}{}
				}
				extractEnvFromAttestation(att, &rec)
				st = toCompStateF5(rec)
			} else if bid := asString(bm["builder_id"]); bid != "" {
				signers[bid] = struct{}{}
			}
			rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(bm["issues"]))
		}
	}
	applyCompStateF5(&rec, st)
	rec.Signers = sortedKeys(signers)
	if cnts, err := faricli.TryLegatusExtractFinalizeCompCounts(
		int64(len(rec.Signers)), int64(len(ops)), int64(len(hosts)),
		false, false, false, 0, false, 0,
		int64(rec.DistinctOperators), int64(rec.DistinctHosts), true,
	); err == nil {
		rec.DistinctSigners, rec.DistinctOperators, rec.DistinctHosts = int(cnts.F0), int(cnts.F1), int(cnts.F2)
	}
	extractEnvFromObject(m, &rec)
	rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(m["issues"]))
	return rec
}

func parseCapsuleManifestMap(m map[string]any, base ReproductionRecord) ReproductionRecord {
	rec := base
	rec.ReportKind = SchemaSpeculumCapsule
	if rec.Project == "" {
		rec.Project = "speculum"
	}
	rec.CapsuleID = asString(m["capsule_id"])
	rec.ParentCapsuleSHA256 = asString(m["parent_capsule_sha256"])
	rec.TimestampUTC = firstNonEmpty(asString(m["created_at_utc"]), asString(m["timestamp_utc"]))
	rec.ExpiresAtUTC = asString(m["expires_at_utc"])
	rec.DisclosureMode = strings.ToLower(strings.TrimSpace(asString(m["disclosure_mode"])))
	rec.SourceRevision = asString(m["source_revision"])
	rec.RecipeDigest = asString(m["recipe_digest"])
	rec.Method = firstNonEmpty(asString(m["method"]), "byte")
	rec.MethodPolicySHA256 = asString(m["method_policy_sha256"])
	rec.TreeSHA256 = asString(m["tree_sha256"])
	rec.ArtifactName = firstNonEmpty(asString(m["artifact_name"]), asString(m["artifact"]))
	rec.ArtifactSHA256 = asString(m["artifact_sha256"])
	if v := normalizeVerdict(asString(m["verdict"])); v != "" {
		rec.Verdict = v
	}

	if entries, ok := m["entries"].([]any); ok {
		rec.EntryCount = len(entries)
		var curRed, curEnc int64
		curArt := fitF5UTF8(rec.ArtifactName, 512)
		curSha := fitF5UTF8(rec.ArtifactSHA256, 128)
		for start := 0; start < len(entries); start += 512 {
			end := start + 512
			if end > len(entries) {
				end = len(entries)
			}
			rawE := make([]faricli.CapsuleEntryRawF5, 0, end-start)
			for _, item := range entries[start:end] {
				if em, ok := asMap(item); ok {
					rb, _ := asBool(em["redacted"])
					eb, _ := asBool(em["encrypted"])
					rawE = append(rawE, faricli.CapsuleEntryRawF5{
						Path: fitF5UTF8(asString(em["path"]), 512), Sha256: fitF5UTF8(asString(em["sha256"]), 128),
						Redacted: rb, Encrypted: eb,
					})
				}
			}
			if st, err := faricli.TryLegatusExtractCapsuleEntriesStats(rawE, curRed, curEnc, curArt, curSha); err == nil {
				curRed, curEnc, curArt, curSha = st.RedactedCount, st.EncryptedCount, st.ArtifactName, st.ArtifactSha256
			}
		}
		rec.RedactedCount = int(curRed)
		rec.EncryptedCount = int(curEnc)
		rec.ArtifactName = curArt
		rec.ArtifactSHA256 = curSha
	}
	extractEnvFromObject(m, &rec)
	return rec
}

func parseTestisQuorumMap(m map[string]any, base ReproductionRecord) ReproductionRecord {
	rec := base
	if tq, err := faricli.TryLegatusExtractNormalizeTestisQuorum(faricli.TestisQuorumInF5{
		Project: fitF5UTF8(rec.Project, 128), RawVerdict: fitF5UTF8(asString(m["verdict"]), 64),
		CurVerdict: fitF5UTF8(rec.Verdict, 64), RawMethod: fitF5UTF8(asString(m["method"]), 128),
		ArtifactName: fitF5UTF8(asString(m["artifact_name"]), 256), RequestId: fitF5UTF8(asString(m["request_id"]), 256),
		AgreedArtifactSha: fitF5UTF8(asString(m["agreed_artifact_sha256"]), 128), OwnerSha: fitF5UTF8(asString(m["owner_sha256"]), 128),
	}); err == nil {
		rec.ReportKind = tq.ReportKind
		rec.Project = tq.Project
		rec.Verdict = tq.Verdict
		rec.Method = tq.Method
		rec.ArtifactName = tq.ArtifactName
		rec.ArtifactSHA256 = tq.ArtifactSha256
		if tq.SecondarySha256 != "" {
			rec.SecondarySHA256 = tq.SecondarySha256
		}
	}
	rec.MethodPolicySHA256 = asString(m["method_policy_sha256"])
	if k, ok := asInt(m["k"]); ok {
		rec.QuorumK = k
	}
	if n, ok := asInt(m["n"]); ok {
		rec.QuorumN = n
	}
	if vc, ok := asInt(m["valid_count"]); ok {
		rec.ValidCount = vc
	}
	if ac, ok := asInt(m["agreeing_count"]); ok {
		rec.AgreeingCount = ac
	}
	if dops, ok := asInt(m["distinct_operators"]); ok {
		rec.DistinctOperators = dops
	}
	if dhosts, ok := asInt(m["distinct_hosts"]); ok {
		rec.DistinctHosts = dhosts
	}
	rec.SourceRevision = asString(m["source_revision"])
	rec.RecipeDigest = asString(m["recipe_digest"])
	rec.CapsuleSHA256 = asString(m["capsule_sha256"])
	rec.TimestampUTC = firstNonEmpty(asString(m["evaluated_at_utc"]), asString(m["timestamp_utc"]))
	signers := make(map[string]struct{})
	for _, field := range []string{"agreeing_builders", "disagreeing_builders"} {
		for _, s := range asStringSlice(m[field]) {
			signers[s] = struct{}{}
		}
	}
	rec.Signers = sortedKeys(signers)
	rec.DistinctSigners = len(rec.Signers)
	rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(m["issues"]))
	extractEnvFromObject(m, &rec)
	return rec
}

func parseNectereReceiptMap(m map[string]any, base ReproductionRecord) ReproductionRecord {
	rec := base
	var polMethod, polPolicySHA string
	if pol, ok := asMap(m["policy"]); ok {
		polMethod = asString(pol["method"])
		polPolicySHA = asString(pol["method_policy_sha256"])
		if q, ok := asMap(pol["quorum"]); ok {
			applyQuorumPolicyMap(q, &rec)
		}
	}
	if nr, err := faricli.TryLegatusExtractNormalizeNectereReceipt(faricli.NectereReceiptInF5{
		Project: fitF5UTF8(rec.Project, 128), RawVerdict: fitF5UTF8(asString(m["verdict"]), 64),
		CurVerdict: fitF5UTF8(rec.Verdict, 64), RawMethod: fitF5UTF8(asString(m["method"]), 128),
		RawPolicySha: fitF5UTF8(asString(m["method_policy_sha256"]), 128),
		PolMethod: fitF5UTF8(polMethod, 128), PolPolicySha: fitF5UTF8(polPolicySHA, 128),
		ArtifactName: fitF5UTF8(asString(m["artifact_name"]), 256), Target: fitF5UTF8(asString(m["target"]), 256), TaskName: fitF5UTF8(asString(m["task_name"]), 256),
		AgreedSha: fitF5UTF8(asString(m["agreed_artifact_sha256"]), 128), ArtifactSha: fitF5UTF8(asString(m["artifact_sha256"]), 128), Digest: fitF5UTF8(asString(m["digest"]), 128),
		EvalUtc: fitF5UTF8(asString(m["evaluated_at_utc"]), 64), TsUtc: fitF5UTF8(asString(m["timestamp_utc"]), 64), CreatedUtc: fitF5UTF8(asString(m["created_at_utc"]), 64),
	}); err == nil {
		rec.ReportKind = nr.ReportKind
		rec.Project = nr.Project
		rec.Verdict = nr.Verdict
		rec.Method = nr.Method
		rec.MethodPolicySHA256 = nr.MethodPolicySha256
		rec.ArtifactName = nr.ArtifactName
		rec.ArtifactSHA256 = nr.ArtifactSha256
		rec.TimestampUTC = nr.TimestampUtc
	}
	rec.CapsuleSHA256 = asString(m["capsule_sha256"])
	rec.SourceRevision = asString(m["source_revision"])
	rec.RecipeDigest = asString(m["recipe_digest"])
	if dops, ok := asInt(m["distinct_operators"]); ok {
		rec.DistinctOperators = dops
	}
	if dhosts, ok := asInt(m["distinct_hosts"]); ok {
		rec.DistinctHosts = dhosts
	}
	if ac, ok := asInt(m["agreeing_count"]); ok {
		rec.AgreeingCount = ac
	}
	if res, ok := asMap(m["result"]); ok {
		enrichFromWrapper(res, &rec)
	}
	if inner, ok := asMap(m["quorum_report"]); ok {
		sub := parseQuorumMap(inner, rec)
		mergeRecordMissing(&rec, sub)
	} else if inner, ok := asMap(m["comparison"]); ok {
		sub := parseComparisonMap(inner, rec)
		mergeRecordMissing(&rec, sub)
	}
	extractEnvFromObject(m, &rec)
	rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(m["issues"]))
	return rec
}

func parseSingleVerifyMap(m map[string]any, att map[string]any, base ReproductionRecord) ReproductionRecord {
	rec := base
	verified, _ := asBool(m["verified"])
	rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(m["issues"]))
	if sv, err := faricli.TryLegatusExtractNormalizeSingleVerify(faricli.SingleVerifyInF5{
		Project: fitF5UTF8(rec.Project, 128), RawVerdict: fitF5UTF8(asString(m["verdict"]), 64),
		Verified: verified, InferredVerdict: fitF5UTF8(inferVerdictFromReasons(rec.ReasonCodes, VerdictUnverifiable), 64),
		AttMethod: fitF5UTF8(asString(att["method"]), 128), TopMethod: fitF5UTF8(asString(m["method"]), 128),
		AttPolicySha: fitF5UTF8(asString(att["method_policy_sha256"]), 128), TopPolicySha: fitF5UTF8(asString(m["method_policy_sha256"]), 128),
		SignerId: fitF5UTF8(asString(att["signer_id"]), 128), OperatorId: fitF5UTF8(asString(att["operator_id"]), 128), HostId: fitF5UTF8(asString(att["host_id"]), 128),
	}); err == nil {
		rec.ReportKind = sv.ReportKind
		rec.Project = sv.Project
		rec.Verdict = sv.Verdict
		rec.Method = sv.Method
		rec.MethodPolicySHA256 = sv.MethodPolicySha256
		rec.DistinctSigners = int(sv.DistinctSigners)
		rec.DistinctOperators = int(sv.DistinctOperators)
		rec.DistinctHosts = int(sv.DistinctHosts)
	}
	rec.ArtifactName = asString(att["artifact_name"])
	rec.ArtifactSHA256 = asString(att["artifact_sha256"])
	rec.SourceRevision = asString(att["source_revision"])
	rec.RecipeDigest = asString(att["recipe_digest"])
	rec.TimestampUTC = asString(att["timestamp_utc"])
	rec.ExpiresAtUTC = asString(att["expires_at_utc"])
	if sid := asString(att["signer_id"]); sid != "" {
		rec.Signers = []string{sid}
	}
	extractEnvFromAttestation(att, &rec)
	return rec
}

func parseAttestationEnvelopeMap(m map[string]any, base ReproductionRecord) (ReproductionRecord, bool) {
	payload, ok := asMap(m["payload"])
	if !ok {
		return ReproductionRecord{}, false
	}
	rec := base
	rec.ReportKind = SchemaSpeculumAttestEnv
	if rec.Project == "" {
		rec.Project = "speculum"
	}
	rec.Verdict = firstNonEmpty(normalizeVerdict(asString(m["verdict"])), VerdictInconclusive)
	rec.ArtifactName = asString(payload["artifact_name"])
	rec.ArtifactSHA256 = asString(payload["artifact_sha256"])
	rec.SourceRevision = asString(payload["source_revision"])
	rec.RecipeDigest = asString(payload["recipe_digest"])
	rec.Method = firstNonEmpty(asString(payload["method"]), "byte")
	rec.MethodPolicySHA256 = asString(payload["method_policy_sha256"])
	rec.TimestampUTC = asString(payload["timestamp_utc"])
	rec.ExpiresAtUTC = asString(payload["expires_at_utc"])
	if sid := asString(payload["signer_id"]); sid != "" {
		rec.Signers = []string{sid}
		rec.DistinctSigners = 1
	}
	extractEnvFromAttestation(payload, &rec)
	return rec, true
}

func parseExecutionResultMap(m map[string]any, base ReproductionRecord) (ReproductionRecord, bool) {
	rec := base
	rec.ReportKind = SchemaSpeculumExecResult
	if rec.Project == "" {
		rec.Project = "speculum"
	}
	if att, ok := asMap(m["attestation"]); ok {
		if _, ok := asMap(att["payload"]); ok {
			sub, _ := parseAttestationEnvelopeMap(att, rec)
			rec = sub
		} else {
			rec.ArtifactName = asString(att["artifact_name"])
			rec.ArtifactSHA256 = asString(att["artifact_sha256"])
			rec.SourceRevision = asString(att["source_revision"])
			rec.RecipeDigest = asString(att["recipe_digest"])
		}
	}
	if rec.Verdict == "" {
		rec.Verdict = firstNonEmpty(normalizeVerdict(asString(m["verdict"])), VerdictInconclusive)
	}
	if rec.TimestampUTC == "" {
		rec.TimestampUTC = asString(m["completed_at_utc"])
	}
	extractEnvFromObject(m, &rec)
	return rec, rec.ArtifactName != "" || rec.ArtifactSHA256 != ""
}

func parseGenericVerdictMap(m map[string]any, base ReproductionRecord) ReproductionRecord {
	rec := base
	gv, err := faricli.TryLegatusExtractNormalizeGeneric(faricli.GenericVerdictInF5{
		Schema:             fitF5UTF8(asString(m["schema"]), 128),
		ArtifactName:       fitF5UTF8(asString(m["artifact_name"]), 256),
		Artifact:           fitF5UTF8(asString(m["artifact"]), 256),
		Target:             fitF5UTF8(asString(m["target"]), 256),
		CapsuleId:          fitF5UTF8(asString(m["capsule_id"]), 256),
		AgreedSha:          fitF5UTF8(asString(m["agreed_artifact_sha256"]), 128),
		ArtifactSha:        fitF5UTF8(asString(m["artifact_sha256"]), 128),
		ExpectedSha:        fitF5UTF8(asString(m["expected_sha256"]), 128),
		ObservedSha:        fitF5UTF8(asString(m["observed_sha256"]), 128),
		Method:             fitF5UTF8(asString(m["method"]), 128),
		VerificationMethod: fitF5UTF8(asString(m["verification_method"]), 128),
		EvalUtc:            fitF5UTF8(asString(m["evaluated_at_utc"]), 64),
		TsUtc:              fitF5UTF8(asString(m["timestamp_utc"]), 64),
		CreatedUtc:         fitF5UTF8(asString(m["created_at_utc"]), 64),
		DisclosureMode:     fitF5UTF8(asString(m["disclosure_mode"]), 64),
	})
	if err == nil {
		rec.ReportKind, rec.ArtifactName, rec.ArtifactSHA256 = gv.ReportKind, gv.ArtifactName, gv.ArtifactSha256
		rec.SecondarySHA256, rec.Method, rec.TimestampUTC, rec.DisclosureMode = gv.SecondarySha256, gv.Method, gv.TimestampUtc, gv.DisclosureMode
	}
	rec.Verdict = normalizeVerdict(asString(m["verdict"]))
	rec.SourceRevision = asString(m["source_revision"])
	rec.RecipeDigest = asString(m["recipe_digest"])
	rec.MethodPolicySHA256 = asString(m["method_policy_sha256"])
	rec.CapsuleSHA256 = asString(m["capsule_sha256"])
	rec.CapsuleID = asString(m["capsule_id"])
	rec.ExpiresAtUTC = asString(m["expires_at_utc"])
	if k, ok := asInt(m["k"]); ok {
		rec.QuorumK = k
	}
	if n, ok := asInt(m["n"]); ok {
		rec.QuorumN = n
	}
	if vc, ok := asInt(m["valid_count"]); ok {
		rec.ValidCount = vc
	}
	if ac, ok := asInt(m["agreeing_count"]); ok {
		rec.AgreeingCount = ac
	}
	if dops, ok := asInt(m["distinct_operators"]); ok {
		rec.DistinctOperators = dops
	}
	if dhosts, ok := asInt(m["distinct_hosts"]); ok {
		rec.DistinctHosts = dhosts
	}
	if signers := asStringSlice(m["signers"]); len(signers) > 0 {
		rec.Signers = uniqueSorted(signers)
		rec.DistinctSigners = len(rec.Signers)
	}
	extractEnvFromObject(m, &rec)
	rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(m["issues"]))
	return rec
}

func extractLegacySpeculum(m map[string]any, base ReproductionRecord, status Status, now time.Time) (ReproductionRecord, bool) {
	reproBool, hasRepro := asBool(m["reproducible"])
	out, err := faricli.TryLegatusExtractLegacySpeculum(faricli.LegacySpeculumInF5{
		ArtifactName:   fitF5UTF8(firstNonEmpty(asString(m["artifact"]), asString(m["artifact_name"])), 256),
		ExpectedSha256: fitF5UTF8(asString(m["expected_sha256"]), 128),
		ObservedSha256: fitF5UTF8(asString(m["observed_sha256"]), 128),
		HasRepro:       hasRepro,
		ReproBool:      reproBool,
		Method:         fitF5UTF8(asString(m["method"]), 128),
		SourceRevision: fitF5UTF8(asString(m["source_revision"]), 256),
		RecipeDigest:   fitF5UTF8(asString(m["recipe_digest"]), 128),
		TimestampUtc:   fitF5UTF8(asString(m["timestamp_utc"]), 64),
		ReportStatus:   fitF5UTF8(string(status), 32),
	})
	if err != nil || !out.Matched {
		return ReproductionRecord{}, false
	}
	rec := base
	rec.ReportKind = "speculum/legacy"
	rec.ArtifactName, rec.ArtifactSHA256, rec.SecondarySHA256 = out.ArtifactName, out.ArtifactSha256, out.SecondarySha256
	rec.Method, rec.Verdict = out.Method, out.Verdict
	rec.SourceRevision = asString(m["source_revision"])
	rec.RecipeDigest = asString(m["recipe_digest"])
	rec.TimestampUTC = asString(m["timestamp_utc"])
	extractEnvFromObject(m, &rec)
	finalizeReproductionRecord(&rec, now)
	return rec, true
}

func enrichFromWrapper(wrapper map[string]any, rec *ReproductionRecord) {
	rcVal, hasRC := asInt(wrapper["redacted_count"])
	ecVal, hasEC := asInt(wrapper["encrypted_count"])
	var redMode string
	var entryModes []string
	if red, ok := asMap(wrapper["redactions"]); ok {
		redMode = asString(red["mode"])
		if entries, ok := red["entries"].([]any); ok {
			for _, item := range entries {
				if em, ok := asMap(item); ok {
					entryModes = append(entryModes, fitF5UTF8(asString(em["mode"]), 64))
				}
			}
		}
	}
	var entryRed, entryEnc int64
	for start := 0; start < len(entryModes); start += 256 {
		end := start + 256
		if end > len(entryModes) {
			end = len(entryModes)
		}
		if cnts, err := faricli.TryLegatusExtractCountRedactionModes(entryModes[start:end], entryRed, entryEnc); err == nil {
			entryRed, entryEnc = cnts.F0, cnts.F1
		}
	}
	if wOut, err := faricli.TryLegatusExtractEnrichWrapper(faricli.WrapperEnrichInF5{
		WrapperCapsuleSha:   fitF5UTF8(asString(wrapper["capsule_sha256"]), 128),
		WrapperDisclosure:   fitF5UTF8(asString(wrapper["disclosure_mode"]), 64),
		HasRedactedCount:    hasRC,
		WrapperRedacted:     int64(rcVal),
		HasEncryptedCount:   hasEC,
		WrapperEncrypted:    int64(ecVal),
		RedactionsMode:      fitF5UTF8(redMode, 64),
		EntryRedactedCnt:    entryRed,
		EntryEncryptedCnt:   entryEnc,
		CurCapsuleSha:       fitF5UTF8(rec.CapsuleSHA256, 128),
		CurDisclosure:       fitF5UTF8(rec.DisclosureMode, 64),
		CurDisclosurePolicy: fitF5UTF8(rec.DisclosurePolicyMode, 64),
		CurRedacted:         int64(rec.RedactedCount),
		CurEncrypted:        int64(rec.EncryptedCount),
	}); err == nil {
		rec.CapsuleSHA256 = wOut.CapsuleSha256
		rec.DisclosureMode = wOut.DisclosureMode
		rec.DisclosurePolicyMode = wOut.DisclosurePolicyMode
		rec.RedactedCount = int(wOut.RedactedCount)
		rec.EncryptedCount = int(wOut.EncryptedCount)
	}
	if seal, ok := asMap(wrapper["seal"]); ok {
		if v, ok := asBool(seal["verified"]); ok && v {
			rec.SealVerified = true
		}
		if sid := asString(seal["signer_id"]); sid != "" && rec.SealSignerID == "" {
			rec.SealSignerID = sid
		}
	}
	if sv, ok := asBool(wrapper["seal_verified"]); ok && sv {
		rec.SealVerified = true
	}
	if sid := asString(wrapper["seal_signer_id"]); sid != "" && rec.SealSignerID == "" {
		rec.SealSignerID = sid
	}
	if verified, ok := asBool(wrapper["verified"]); ok && !verified && rec.Verdict == VerdictReproduced {
		rec.Verdict = inferVerdictFromReasons(extractIssueCodes(wrapper["issues"]), VerdictUnverifiable)
	}
	if k, ok := asInt(wrapper["k"]); ok && rec.QuorumK == 0 {
		rec.QuorumK = k
	}
	if n, ok := asInt(wrapper["n"]); ok && rec.QuorumN == 0 {
		rec.QuorumN = n
	}
	if ac, ok := asInt(wrapper["agreeing_count"]); ok && rec.AgreeingCount == 0 {
		rec.AgreeingCount = ac
	}
	if vc, ok := asInt(wrapper["valid_count"]); ok && rec.ValidCount == 0 {
		rec.ValidCount = vc
	}
	if dops, ok := asInt(wrapper["distinct_operators"]); ok && rec.DistinctOperators == 0 {
		rec.DistinctOperators = dops
	}
	if dhosts, ok := asInt(wrapper["distinct_hosts"]); ok && rec.DistinctHosts == 0 {
		rec.DistinctHosts = dhosts
	}
	for _, key := range []string{"quorum_report", "comparison", "report"} {
		if sub, ok := asMap(wrapper[key]); ok {
			schema := asString(sub["schema"])
			switch {
			case schema == SchemaSpeculumQuorum || sub["builders"] != nil:
				parsed := parseQuorumMap(sub, ReproductionRecord{})
				mergeRecordMissing(rec, parsed)
			case schema == SchemaSpeculumComparison || sub["attestation_a"] != nil:
				parsed := parseComparisonMap(sub, ReproductionRecord{})
				mergeRecordMissing(rec, parsed)
			}
		}
	}
	if qpol, ok := asMap(wrapper["quorum_policy"]); ok {
		applyQuorumPolicyMap(qpol, rec)
	}
	if mpol, ok := asMap(wrapper["method_policy"]); ok {
		applyMethodPolicyMap(mpol, rec)
	}
	extractEnvFromObject(wrapper, rec)
	rec.ReasonCodes = mergeStrings(rec.ReasonCodes, extractIssueCodes(wrapper["issues"]))
}

func applyQuorumPolicyMap(q map[string]any, rec *ReproductionRecord) {
	pk, hasK := asInt(q["k"])
	pn, hasN := asInt(q["n"])
	po, hasO := asInt(q["min_distinct_operators"])
	ph, hasH := asInt(q["min_distinct_hosts"])
	if out, err := faricli.TryLegatusExtractApplyPolicies(faricli.PolicyMergeInF5{
		CurK: int64(rec.QuorumK), CurN: int64(rec.QuorumN), CurMinOps: int64(rec.MinDistinctOperators), CurMinHosts: int64(rec.MinDistinctHosts),
		CurMethod: fitF5UTF8(rec.Method, 128), HasPolK: hasK, PolK: int64(pk), HasPolN: hasN, PolN: int64(pn),
		HasPolMinOps: hasO, PolMinOps: int64(po), HasPolMinHosts: hasH, PolMinHosts: int64(ph),
	}); err == nil {
		rec.QuorumK, rec.QuorumN, rec.MinDistinctOperators, rec.MinDistinctHosts = int(out.QuorumK), int(out.QuorumN), int(out.MinOps), int(out.MinHosts)
	}
}

func applyMethodPolicyMap(mp map[string]any, rec *ReproductionRecord) {
	if out, err := faricli.TryLegatusExtractApplyPolicies(faricli.PolicyMergeInF5{
		CurMethod: fitF5UTF8(rec.Method, 128), PolMethod: fitF5UTF8(asString(mp["method"]), 128),
	}); err == nil {
		rec.Method = out.Method
	}
	if env, ok := asMap(mp["environment"]); ok {
		extractEnvMap(env, rec)
	}
}

func mergeRecordMissing(dst *ReproductionRecord, src ReproductionRecord) {
	combinedSigners := mergeStrings(dst.Signers, src.Signers)
	plan, err := farirepro.TryReproPlanMergeMissing(farirepro.MergeMetaInF5{
		DstHasArtName: dst.ArtifactName != "", SrcHasArtName: src.ArtifactName != "",
		DstHasArtSha: dst.ArtifactSHA256 != "", SrcHasArtSha: src.ArtifactSHA256 != "",
		DstHasSecSha: dst.SecondarySHA256 != "", SrcHasSecSha: src.SecondarySHA256 != "", SrcSecEqDstArt: src.SecondarySHA256 == dst.ArtifactSHA256,
		DstHasSrcRev: dst.SourceRevision != "", SrcHasSrcRev: src.SourceRevision != "",
		DstHasRecipe: dst.RecipeDigest != "", SrcHasRecipe: src.RecipeDigest != "",
		DstMethod: fitF5UTF8(dst.Method, 128), SrcMethod: fitF5UTF8(src.Method, 128),
		DstHasPolSha: dst.MethodPolicySHA256 != "", SrcHasPolSha: src.MethodPolicySHA256 != "",
		DstQuorumK: int64(dst.QuorumK), SrcQuorumK: int64(src.QuorumK), DstQuorumN: int64(dst.QuorumN), SrcQuorumN: int64(src.QuorumN),
		DstValidCount: int64(dst.ValidCount), SrcValidCount: int64(src.ValidCount), DstAgreeingCount: int64(dst.AgreeingCount), SrcAgreeingCount: int64(src.AgreeingCount),
		DstDistinctOps: int64(dst.DistinctOperators), SrcDistinctOps: int64(src.DistinctOperators), DstDistinctHosts: int64(dst.DistinctHosts), SrcDistinctHosts: int64(src.DistinctHosts),
		DstMinOps: int64(dst.MinDistinctOperators), SrcMinOps: int64(src.MinDistinctOperators), DstMinHosts: int64(dst.MinDistinctHosts), SrcMinHosts: int64(src.MinDistinctHosts),
		DstDistinctSigners: int64(dst.DistinctSigners), SrcDistinctSigners: int64(src.DistinctSigners), CombinedSignersLen: int64(len(combinedSigners)),
		DstHasTs: dst.TimestampUTC != "", SrcHasTs: src.TimestampUTC != "", DstHasExp: dst.ExpiresAtUTC != "", SrcHasExp: src.ExpiresAtUTC != "",
		DstHasEnvDig: dst.EnvironmentDigest != "", SrcHasEnvDig: src.EnvironmentDigest != "",
		DstEnvSumReplaceable: dst.EnvironmentSummary == "" || strings.HasPrefix(dst.EnvironmentSummary, "isolation="), SrcHasEnvSum: src.EnvironmentSummary != "",
		DstHasSummary: dst.Summary != "", SrcHasSummary: src.Summary != "",
	})
	if err != nil {
		panic(err)
	}
	if plan.TakeArtName { dst.ArtifactName = src.ArtifactName }
	if plan.TakeArtSha { dst.ArtifactSHA256 = src.ArtifactSHA256 }
	if plan.TakeSecSha { dst.SecondarySHA256 = src.SecondarySHA256 }
	if plan.TakeSrcRev { dst.SourceRevision = src.SourceRevision }
	if plan.TakeRecipe { dst.RecipeDigest = src.RecipeDigest }
	if plan.TakeMethod { dst.Method = src.Method }
	if plan.TakePolSha { dst.MethodPolicySHA256 = src.MethodPolicySHA256 }
	if plan.TakeTs { dst.TimestampUTC = src.TimestampUTC }
	if plan.TakeExp { dst.ExpiresAtUTC = src.ExpiresAtUTC }
	if plan.TakeEnvDig { dst.EnvironmentDigest = src.EnvironmentDigest }
	if plan.TakeEnvSum { dst.EnvironmentSummary = src.EnvironmentSummary }
	if plan.TakeSummary { dst.Summary = src.Summary }
	dst.QuorumK, dst.QuorumN = int(plan.QuorumK), int(plan.QuorumN)
	dst.ValidCount, dst.AgreeingCount = int(plan.ValidCount), int(plan.AgreeingCount)
	dst.DistinctOperators, dst.DistinctHosts = int(plan.DistinctOps), int(plan.DistinctHosts)
	dst.MinDistinctOperators, dst.MinDistinctHosts = int(plan.MinOps), int(plan.MinHosts)
	dst.DistinctSigners, dst.Signers = int(plan.DistinctSigners), combinedSigners
	dst.ReasonCodes = mergeStrings(dst.ReasonCodes, src.ReasonCodes)
}

func finalizeReproductionRecord(rec *ReproductionRecord, now time.Time) {
	hasNow := !now.IsZero()
	nowSec, nowNsec := int64(0), int64(0)
	if hasNow {
		u := now.UTC()
		nowSec, nowNsec = u.Unix(), int64(u.Nanosecond())
	}
	rec.Signers = uniqueSorted(rec.Signers)
	rec.ReasonCodes = uniqueSorted(rec.ReasonCodes)
	out, err := farirepro.TryReproFinalizeVerdictAndIndep(
		fitF5UTF8(rec.Verdict, 64), fitF5UTF8(rec.ExpiresAtUTC, 128), hasNow, nowSec, nowNsec,
		capF5Slice(rec.ReasonCodes, 128, 256), int64(rec.QuorumK), int64(rec.MinDistinctOperators),
		int64(rec.MinDistinctHosts), int64(rec.DistinctOperators), int64(rec.DistinctHosts),
		int64(rec.DistinctSigners), int64(rec.ValidCount), int64(len(rec.Signers)),
	)
	if err != nil {
		panic(err)
	}
	rec.Verdict = out.Verdict
	if out.ExpiredHit {
		rec.ReasonCodes = mergeStrings(rec.ReasonCodes, []string{"expired"})
	}
	rec.DistinctSigners = int(out.DistinctSigners)
	rec.IndependenceStatus = out.IndependenceStatus
	rec.SearchIndex = buildReproductionSearchIndex(*rec)
}

func computeIndependenceStatus(r ReproductionRecord) string {
	v, err := farirepro.TryReproComputeIndependence(
		capF5Slice(r.ReasonCodes, 128, 256), int64(r.QuorumK), int64(r.MinDistinctOperators),
		int64(r.MinDistinctHosts), int64(r.DistinctOperators), int64(r.DistinctHosts),
		int64(r.DistinctSigners), fitF5UTF8(r.Verdict, 64), int64(r.ValidCount), int64(len(r.Signers)),
	)
	if err != nil {
		return ""
	}
	return v
}

func buildReproductionSearchIndex(r ReproductionRecord) string {
	fields := []string{
		r.Project, r.ArtifactName, r.ArtifactSHA256, r.SecondarySHA256,
		r.SourceRevision, r.RecipeDigest, r.Method, r.MethodPolicySHA256,
		r.Verdict, r.VerdictLabel(), r.IndependenceStatus, r.IndependenceBadge(),
		r.DisclosureMode, r.DisclosurePolicyMode, r.DisclosureBadge(),
		r.CapsuleID, r.CapsuleSHA256, r.ParentCapsuleSHA256, r.TreeSHA256,
		r.SealSignerID, r.EnvironmentDigest, r.EnvironmentSummary,
		r.Summary, r.Source, r.ReportKind,
	}
	fields = append(fields, r.Signers...)
	fields = append(fields, r.ReasonCodes...)
	tokens := make([]string, 0, len(fields)*2)
	for _, f := range fields {
		t := strings.TrimSpace(f)
		if t == "" {
			continue
		}
		tokens = appendLoweredUTF8Chunks(tokens, t, len(tokens) > 0)
	}
	var acc string
	for start := 0; start < len(tokens) && utf8.RuneCountInString(acc) < maxSearchIndexRunes; start += 64 {
		end := start + 64
		if end > len(tokens) {
			end = len(tokens)
		}
		if next, err := farirepro.TryReproSearchIndexAppendTokens(acc, tokens[start:end]); err == nil {
			acc = next
		}
	}
	if out, err := farirepro.TryReproSearchIndexFinalize(acc); err == nil {
		return out
	}
	return acc
}

func extractEnvFromAttestation(att map[string]any, rec *ReproductionRecord) {
	if iso := asString(att["isolation_domain"]); iso != "" && rec.EnvironmentSummary == "" {
		rec.EnvironmentSummary = "isolation=" + iso
	}
	if me, ok := asMap(att["method_evidence"]); ok {
		if td := asString(me["toolchain_digest"]); td != "" && rec.EnvironmentDigest == "" {
			rec.EnvironmentDigest = td
		}
		if claims, ok := me["environment_claims"].([]any); ok && len(claims) > 0 {
			var entries []farirepro.KVEntryF5
			for _, item := range claims {
				if cm, ok := asMap(item); ok {
					entries = append(entries, farirepro.KVEntryF5{
						Key:   fitF5UTF8(asString(cm["key"]), 512),
						Value: fitF5UTF8(asString(cm["value"]), 1024),
					})
				}
			}
			var parts []string
			for start := 0; start < len(entries); start += 64 {
				end := start + 64
				if end > len(entries) {
					end = len(entries)
				}
				if batch, err := farirepro.TryReproFormatEnvClaimsBatch(entries[start:end]); err == nil {
					parts = append(parts, batch...)
				}
			}
			if len(parts) > 0 {
				sort.Strings(parts)
				rec.EnvironmentSummary = strings.Join(parts, " · ")
			}
		}
	}
}

func extractEnvFromObject(m map[string]any, rec *ReproductionRecord) {
	if ed := firstNonEmpty(asString(m["environment_digest"]), asString(m["toolchain_digest"])); ed != "" && rec.EnvironmentDigest == "" {
		rec.EnvironmentDigest = ed
	}
	if es := asString(m["environment_summary"]); es != "" && (rec.EnvironmentSummary == "" || strings.HasPrefix(rec.EnvironmentSummary, "isolation=")) {
		rec.EnvironmentSummary = es
	}
	if envMap, ok := asMap(m["environment"]); ok {
		extractEnvMap(envMap, rec)
	} else if envStr := asString(m["environment"]); envStr != "" && (rec.EnvironmentSummary == "" || strings.HasPrefix(rec.EnvironmentSummary, "isolation=")) {
		rec.EnvironmentSummary = envStr
	}
}

func extractEnvMap(env map[string]any, rec *ReproductionRecord) {
	td := firstNonEmpty(asString(env["toolchain_digest"]), asString(env["compiler_digest"]), asString(env["sysroot_digest"]), asString(env["digest"]))
	canReplace := rec.EnvironmentSummary == "" || strings.HasPrefix(rec.EnvironmentSummary, "isolation=")
	hdr, err := faricli.TryLegatusExtractFormatEnvHeader(faricli.EnvExtractHeaderInF5{
		HasToolchainDigest: td != "",
		ToolchainDigest:    fitF5UTF8(td, 128),
		Goos:               fitF5UTF8(firstNonEmpty(asString(env["goos"]), asString(env["os"])), 64),
		Goarch:             fitF5UTF8(firstNonEmpty(asString(env["goarch"]), asString(env["arch"])), 64),
		Toolchain:          fitF5UTF8(asString(env["toolchain"]), 128),
		Compiler:           fitF5UTF8(asString(env["compiler"]), 128),
		GoVersion:          fitF5UTF8(asString(env["go_version"]), 128),
		Sysroot:            fitF5UTF8(asString(env["sysroot"]), 128),
		IsolationDomain:    fitF5UTF8(asString(env["isolation_domain"]), 128),
	}, fitF5UTF8(rec.EnvironmentDigest, 128), canReplace)
	if err != nil {
		return
	}
	rec.EnvironmentDigest = hdr.EnvDigest
	if hdr.EnvSummary != "" {
		rec.EnvironmentSummary = hdr.EnvSummary
		return
	}
	if !hdr.UseExtraKv {
		return
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]faricli.EnvKvPairInF5, 0, len(keys))
	for _, k := range keys {
		if v := asString(env[k]); v != "" {
			pairs = append(pairs, faricli.EnvKvPairInF5{
				Key: fitF5UTF8(k, 512),
				Val: fitF5UTF8(v, 1024),
			})
		}
	}
	var parts []string
	for start := 0; start < len(pairs); start += 64 {
		end := start + 64
		if end > len(pairs) {
			end = len(pairs)
		}
		if batch, berr := faricli.TryLegatusExtractFormatEnvKvBatch(pairs[start:end]); berr == nil {
			parts = append(parts, batch...)
		}
	}
	if len(parts) > 0 {
		rec.EnvironmentSummary = strings.Join(parts, " · ")
	}
}

func extractIssueCodes(raw any) []string {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	var out []string
	for _, item := range items {
		switch typed := item.(type) {
		case string:
			if s := strings.TrimSpace(typed); s != "" {
				out = append(out, s)
			}
		case map[string]any:
			if code := strings.TrimSpace(asString(typed["code"])); code != "" {
				out = append(out, code)
			}
		}
	}
	return out
}

func inferVerdictFromReasons(reasons []string, fallback string) string {
	v, err := farirepro.TryReproInferVerdictFromReasons(capF5Slice(reasons, 128, 256), fitF5UTF8(fallback, 64))
	if err != nil {
		return fallback
	}
	return v
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok && m != nil
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n > float64(math.MaxInt) || n < float64(math.MinInt) {
			return 0, false
		}
		return int(n), true
	case interface{ Int64() (int64, error) }:
		iv, err := n.Int64()
		if err == nil {
			return int(iv), true
		}
	}
	return 0, false
}

func asStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s := strings.TrimSpace(asString(item)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func allFit256(in []string) bool {
	for _, s := range in {
		if len(s) > 256 || !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) <= 128 && allFit256(in) {
		out, err := farirepro.TryReproUniqueSorted256(in)
		if err != nil || len(out) == 0 {
			return nil
		}
		return out
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			if _, dup := seen[t]; !dup {
				seen[t] = struct{}{}
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	return nilIfEmpty(out)
}

func sortedKeys(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	return uniqueSorted(keys)
}

func mergeStrings(a, b []string) []string {
	if len(a) <= 128 && len(b) <= 128 && allFit256(a) && allFit256(b) {
		out, err := farirepro.TryReproMergeStrings(a, b)
		if err != nil || len(out) == 0 {
			return nil
		}
		return out
	}
	return uniqueSorted(append(append([]string(nil), a...), b...))
}
