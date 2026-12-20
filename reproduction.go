package legatus

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Speculum lifecycle verdict constants (all 8 canonical states).
const (
	VerdictReproduced     = "reproduced"
	VerdictSignedMismatch = "signed_mismatch"
	VerdictUnverifiable   = "unverifiable"
	VerdictUnavailable    = "unavailable"
	VerdictInconclusive   = "inconclusive"
	VerdictStale          = "stale"
	VerdictExpired        = "expired"
	VerdictRevoked        = "revoked"
)

// Historical comparison transition constants.
const (
	TransitionNew       = "new"
	TransitionUnchanged = "unchanged"
	TransitionImproved  = "improved"
	TransitionRegressed = "regressed"
)

// Independence status values surfaced as anti-Sybil badges.
const (
	IndependenceIndependent      = "independent"
	IndependenceSameOperator     = "same_operator"
	IndependenceSameHost         = "same_host"
	IndependenceInsufficient     = "insufficient"
	IndependenceDistinctKeysOnly = "distinct_keys_only"
	IndependenceSingleBuilder    = "single_builder"
)

// Known Speculum and ecosystem wire schemas recognized by Legatus.
const (
	SchemaSpeculumComparison = "speculum/comparison-report/v1"
	SchemaSpeculumQuorum     = "speculum/quorum-report/v1"
	SchemaSpeculumCapsule    = "speculum/capsule/v1"
	SchemaSpeculumRedactions = "speculum/redactions/v1"
	SchemaSpeculumMethodPol  = "speculum/method-policy/v1"
	SchemaSpeculumQuorumPol  = "speculum/quorum-policy/v1"
	SchemaSpeculumAttestEnv  = "speculum/attestation-envelope/v1"
	SchemaSpeculumExecResult = "speculum/execution-result/v1"
	SchemaNectereReceipt     = "nectere/reproduction-receipt/v1"
	SchemaTestisQuorumResult = "testis/quorum-result/v1"
)

// AllReproductionVerdicts lists the 8 canonical Speculum lifecycle states in display order.
var AllReproductionVerdicts = []string{
	VerdictReproduced,
	VerdictSignedMismatch,
	VerdictUnverifiable,
	VerdictUnavailable,
	VerdictInconclusive,
	VerdictStale,
	VerdictExpired,
	VerdictRevoked,
}

// IsValidReproductionVerdict reports whether v is one of the 8 canonical Speculum verdicts.
func IsValidReproductionVerdict(v string) bool {
	switch v {
	case VerdictReproduced,
		VerdictSignedMismatch,
		VerdictUnverifiable,
		VerdictUnavailable,
		VerdictInconclusive,
		VerdictStale,
		VerdictExpired,
		VerdictRevoked:
		return true
	default:
		return false
	}
}

func normalizeVerdict(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if IsValidReproductionVerdict(v) {
		return v
	}
	return ""
}

// verdictHealthRank assigns a total health order across the 8 lifecycle states so
// historical transitions classify improvements and regressions deterministically.
func verdictHealthRank(v string) int {
	switch v {
	case VerdictReproduced:
		return 7
	case VerdictStale:
		return 6
	case VerdictInconclusive:
		return 5
	case VerdictUnavailable:
		return 4
	case VerdictExpired:
		return 3
	case VerdictSignedMismatch:
		return 2
	case VerdictUnverifiable:
		return 1
	case VerdictRevoked:
		return 0
	default:
		return -1
	}
}

func verdictLabel(v string) string {
	switch v {
	case VerdictReproduced:
		return "REPRODUCED"
	case VerdictSignedMismatch:
		return "SIGNED MISMATCH"
	case VerdictUnverifiable:
		return "UNVERIFIABLE"
	case VerdictUnavailable:
		return "UNAVAILABLE"
	case VerdictInconclusive:
		return "INCONCLUSIVE"
	case VerdictStale:
		return "STALE"
	case VerdictExpired:
		return "EXPIRED"
	case VerdictRevoked:
		return "REVOKED"
	default:
		return "UNVERIFIABLE"
	}
}

func verdictSymbol(v string) string {
	switch v {
	case VerdictReproduced:
		return "✓"
	case VerdictSignedMismatch:
		return "≠"
	case VerdictUnverifiable:
		return "✕"
	case VerdictUnavailable:
		return "◌"
	case VerdictInconclusive:
		return "?"
	case VerdictStale:
		return "↺"
	case VerdictExpired:
		return "⏱"
	case VerdictRevoked:
		return "⊘"
	default:
		return "?"
	}
}

// verdictCSSClass returns a strictly whitelisted CSS class token for v.
func verdictCSSClass(v string) string {
	switch v {
	case VerdictReproduced:
		return "repro-reproduced"
	case VerdictSignedMismatch:
		return "repro-signed_mismatch"
	case VerdictUnverifiable:
		return "repro-unverifiable"
	case VerdictUnavailable:
		return "repro-unavailable"
	case VerdictInconclusive:
		return "repro-inconclusive"
	case VerdictStale:
		return "repro-stale"
	case VerdictExpired:
		return "repro-expired"
	case VerdictRevoked:
		return "repro-revoked"
	default:
		return "repro-unverifiable"
	}
}

// VerdictLabel returns the uppercase display label for the record's verdict.
func (r ReproductionRecord) VerdictLabel() string { return verdictLabel(r.Verdict) }

// VerdictSymbol returns the non-color visual indicator for the record's verdict.
func (r ReproductionRecord) VerdictSymbol() string { return verdictSymbol(r.Verdict) }

// VerdictClass returns a strictly whitelisted CSS class token for the verdict.
func (r ReproductionRecord) VerdictClass() string { return verdictCSSClass(r.Verdict) }

// DisplayTarget returns the primary artifact or target identifier for display.
func (r ReproductionRecord) DisplayTarget() string {
	if strings.TrimSpace(r.ArtifactName) != "" {
		return r.ArtifactName
	}
	if strings.TrimSpace(r.CapsuleID) != "" {
		return r.CapsuleID
	}
	if strings.TrimSpace(r.SourceRevision) != "" {
		return r.SourceRevision
	}
	return r.Project
}

// ShortArtifactSHA returns a 12-hex prefix of ArtifactSHA256.
func (r ReproductionRecord) ShortArtifactSHA() string { return shortHex(r.ArtifactSHA256, 12) }

// ShortSecondarySHA returns a 12-hex prefix of SecondarySHA256.
func (r ReproductionRecord) ShortSecondarySHA() string { return shortHex(r.SecondarySHA256, 12) }

// ShortCapsuleSHA returns a 12-hex prefix of CapsuleSHA256.
func (r ReproductionRecord) ShortCapsuleSHA() string { return shortHex(r.CapsuleSHA256, 12) }

// ShortMethodPolicySHA returns a 12-hex prefix of MethodPolicySHA256.
func (r ReproductionRecord) ShortMethodPolicySHA() string { return shortHex(r.MethodPolicySHA256, 12) }

// ShortRecipeDigest returns a 12-hex prefix of RecipeDigest.
func (r ReproductionRecord) ShortRecipeDigest() string { return shortHex(r.RecipeDigest, 12) }

// ShortTreeSHA returns a 12-hex prefix of TreeSHA256.
func (r ReproductionRecord) ShortTreeSHA() string { return shortHex(r.TreeSHA256, 12) }

// ShortSealSignerID returns a 12-hex prefix of SealSignerID.
func (r ReproductionRecord) ShortSealSignerID() string { return shortHex(r.SealSignerID, 12) }

// ShortParentCapsuleSHA returns a 12-hex prefix of ParentCapsuleSHA256.
func (r ReproductionRecord) ShortParentCapsuleSHA() string {
	return shortHex(r.ParentCapsuleSHA256, 12)
}

// EffectiveTime returns TimestampUTC when available, otherwise IngestedAt.
func (r ReproductionRecord) EffectiveTime() string {
	if strings.TrimSpace(r.TimestampUTC) != "" {
		return r.TimestampUTC
	}
	return r.IngestedAt
}

// HasQuorum reports whether this record carries k-of-n quorum metadata.
func (r ReproductionRecord) HasQuorum() bool {
	return r.QuorumK > 0 || r.QuorumN > 0
}

// QuorumSatisfied reports whether this record satisfied a k-of-n quorum policy.
func (r ReproductionRecord) QuorumSatisfied() bool {
	if r.QuorumK <= 0 || r.Verdict != VerdictReproduced {
		return false
	}
	if r.AgreeingCount > 0 && r.AgreeingCount < r.QuorumK {
		return false
	}
	return true
}

// QuorumBadge returns a concise k/n quorum badge string.
func (r ReproductionRecord) QuorumBadge() string {
	if !r.HasQuorum() {
		return ""
	}
	if r.AgreeingCount > 0 {
		return fmt.Sprintf("Quorum %d/%d (%d agreeing)", r.QuorumK, r.QuorumN, r.AgreeingCount)
	}
	if r.ValidCount > 0 {
		return fmt.Sprintf("Quorum %d/%d (%d valid)", r.QuorumK, r.QuorumN, r.ValidCount)
	}
	return fmt.Sprintf("Quorum %d/%d", r.QuorumK, r.QuorumN)
}

// QuorumClass returns a whitelisted badge CSS class for quorum display.
func (r ReproductionRecord) QuorumClass() string {
	if r.QuorumSatisfied() {
		return "badge-ok"
	}
	switch r.Verdict {
	case VerdictUnverifiable, VerdictExpired, VerdictRevoked:
		return "badge-error"
	default:
		return "badge-attention"
	}
}

// IndependenceBadge returns a concise anti-Sybil independence badge label.
func (r ReproductionRecord) IndependenceBadge() string {
	switch r.IndependenceStatus {
	case IndependenceIndependent:
		if r.DistinctOperators > 0 && r.DistinctHosts > 0 {
			return fmt.Sprintf("Independent (%d ops · %d hosts)", r.DistinctOperators, r.DistinctHosts)
		}
		return "Independent"
	case IndependenceSameOperator:
		if r.DistinctOperators > 0 {
			return fmt.Sprintf("Anti-Sybil: Same Operator (%d op)", r.DistinctOperators)
		}
		return "Anti-Sybil: Same Operator"
	case IndependenceSameHost:
		if r.DistinctHosts > 0 {
			return fmt.Sprintf("Anti-Sybil: Same Host (%d host)", r.DistinctHosts)
		}
		return "Anti-Sybil: Same Host"
	case IndependenceInsufficient:
		if r.DistinctOperators > 0 || r.DistinctHosts > 0 {
			return fmt.Sprintf("Insufficient Independence (%d op · %d host)", r.DistinctOperators, r.DistinctHosts)
		}
		return "Insufficient Independence"
	case IndependenceDistinctKeysOnly:
		if r.DistinctSigners > 0 {
			return fmt.Sprintf("Distinct Keys Only (%d signers)", r.DistinctSigners)
		}
		return "Distinct Keys Only"
	case IndependenceSingleBuilder:
		return "Single Builder"
	default:
		return ""
	}
}

// IndependenceClass returns a whitelisted CSS class for the independence badge.
func (r ReproductionRecord) IndependenceClass() string {
	switch r.IndependenceStatus {
	case IndependenceIndependent:
		return "badge-ok"
	case IndependenceSameOperator, IndependenceSameHost, IndependenceInsufficient:
		return "badge-error"
	case IndependenceDistinctKeysOnly:
		return "badge-attention"
	default:
		return "badge-neutral"
	}
}

// DisclosureBadge returns a human-readable selective disclosure state badge.
func (r ReproductionRecord) DisclosureBadge() string {
	mode := strings.ToLower(strings.TrimSpace(r.DisclosureMode))
	if mode == "" {
		return ""
	}
	switch mode {
	case "full":
		return "Disclosure: Full"
	case "redacted":
		if r.RedactedCount > 0 {
			return fmt.Sprintf("Disclosure: Redacted (%d redacted)", r.RedactedCount)
		}
		return "Disclosure: Redacted"
	case "encrypted":
		switch {
		case r.EncryptedCount > 0 && r.RedactedCount > 0:
			return fmt.Sprintf("Disclosure: Encrypted (%d .farix · %d redacted)", r.EncryptedCount, r.RedactedCount)
		case r.EncryptedCount > 0:
			return fmt.Sprintf("Disclosure: Encrypted (%d .farix)", r.EncryptedCount)
		default:
			return "Disclosure: Encrypted"
		}
	default:
		return "Disclosure: " + mode
	}
}

// DisclosureClass returns a whitelisted CSS class for the selective disclosure badge.
func (r ReproductionRecord) DisclosureClass() string {
	switch strings.ToLower(strings.TrimSpace(r.DisclosureMode)) {
	case "full":
		return "badge-ok"
	case "redacted":
		return "badge-attention"
	case "encrypted":
		return "badge-dup"
	default:
		return "badge-neutral"
	}
}

// SealBadge returns a concise badge describing .faris capsule seal verification.
func (r ReproductionRecord) SealBadge() string {
	if r.SealVerified {
		return "Seal: Ed25519 Verified"
	}
	if r.CapsuleID != "" {
		return "Unsealed Capsule"
	}
	return ""
}

// SealClass returns a whitelisted CSS class for the seal badge.
func (r ReproductionRecord) SealClass() string {
	if r.SealVerified {
		return "badge-ok"
	}
	return "badge-attention"
}

// TransitionLabel returns the uppercase display label for a historical transition.
func (h HistoricalComparison) TransitionLabel() string {
	switch h.Transition {
	case TransitionImproved:
		return "IMPROVED"
	case TransitionRegressed:
		return "REGRESSED"
	case TransitionUnchanged:
		return "UNCHANGED"
	default:
		return "NEW"
	}
}

// TransitionClass returns a whitelisted CSS class for the transition badge.
func (h HistoricalComparison) TransitionClass() string {
	switch h.Transition {
	case TransitionImproved:
		return "badge-ok"
	case TransitionRegressed:
		return "badge-error"
	default:
		return "badge-neutral"
	}
}

// LatestVerdictLabel returns the display label of LatestVerdict.
func (h HistoricalComparison) LatestVerdictLabel() string { return verdictLabel(h.LatestVerdict) }

// LatestVerdictSymbol returns the symbol of LatestVerdict.
func (h HistoricalComparison) LatestVerdictSymbol() string { return verdictSymbol(h.LatestVerdict) }

// LatestVerdictClass returns a whitelisted CSS class for LatestVerdict.
func (h HistoricalComparison) LatestVerdictClass() string { return verdictCSSClass(h.LatestVerdict) }

// PreviousVerdictLabel returns the display label of PreviousVerdict.
func (h HistoricalComparison) PreviousVerdictLabel() string { return verdictLabel(h.PreviousVerdict) }

// PreviousVerdictClass returns a whitelisted CSS class for PreviousVerdict.
func (h HistoricalComparison) PreviousVerdictClass() string {
	return verdictCSSClass(h.PreviousVerdict)
}

// ShortLatestSHA returns a 12-hex prefix of LatestSHA256.
func (h HistoricalComparison) ShortLatestSHA() string { return shortHex(h.LatestSHA256, 12) }

// ShortPreviousSHA returns a 12-hex prefix of PreviousSHA256.
func (h HistoricalComparison) ShortPreviousSHA() string { return shortHex(h.PreviousSHA256, 12) }

// HasChanges reports whether any digest flip, state regression, or method/env drift occurred.
func (h HistoricalComparison) HasChanges() bool {
	return h.DigestFlip || h.StateRegression || h.MethodChanged || h.EnvironmentChanged || len(h.Changes) > 0
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// SummarizeReproductions computes aggregate counts across all 8 Speculum verdicts
// and quorum-satisfied evaluations. Returns nil when records is empty.
func SummarizeReproductions(records []ReproductionRecord) *ReproductionSummary {
	if len(records) == 0 {
		return nil
	}
	s := &ReproductionSummary{Total: len(records)}
	for _, r := range records {
		switch r.Verdict {
		case VerdictReproduced:
			s.Reproduced++
		case VerdictSignedMismatch:
			s.SignedMismatch++
		case VerdictUnverifiable:
			s.Unverifiable++
		case VerdictUnavailable:
			s.Unavailable++
		case VerdictInconclusive:
			s.Inconclusive++
		case VerdictStale:
			s.Stale++
		case VerdictExpired:
			s.Expired++
		case VerdictRevoked:
			s.Revoked++
		default:
			s.Unverifiable++
		}
		if r.QuorumSatisfied() {
			s.QuorumMet++
		}
	}
	return s
}

// BuildHistoricalComparisons groups reproduction records by (ArtifactName, SourceRevision),
// orders each target's runs chronologically, and highlights digest flips, state
// regressions/improvements, and method or environment drift across runs.
func BuildHistoricalComparisons(records []ReproductionRecord) []HistoricalComparison {
	if len(records) == 0 {
		return nil
	}

	type groupKey struct {
		artifactNorm string
		revNorm      string
	}
	groups := make(map[groupKey][]ReproductionRecord)
	displayArtifact := make(map[groupKey]string)
	displayRev := make(map[groupKey]string)

	for _, r := range records {
		art := strings.TrimSpace(r.ArtifactName)
		if art == "" {
			art = r.DisplayTarget()
		}
		rev := strings.TrimSpace(r.SourceRevision)
		gk := groupKey{
			artifactNorm: strings.ToLower(art),
			revNorm:      strings.ToLower(rev),
		}
		if _, exists := displayArtifact[gk]; !exists {
			displayArtifact[gk] = art
			displayRev[gk] = rev
		}
		groups[gk] = append(groups[gk], r)
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].artifactNorm != keys[j].artifactNorm {
			return keys[i].artifactNorm < keys[j].artifactNorm
		}
		if displayArtifact[keys[i]] != displayArtifact[keys[j]] {
			return displayArtifact[keys[i]] < displayArtifact[keys[j]]
		}
		return keys[i].revNorm < keys[j].revNorm
	})

	out := make([]HistoricalComparison, 0, len(keys))
	for _, gk := range keys {
		runs := append([]ReproductionRecord(nil), groups[gk]...)
		sort.SliceStable(runs, func(i, j int) bool {
			ti, oki := effectiveRunTime(runs[i])
			tj, okj := effectiveRunTime(runs[j])
			if oki && okj && !ti.Equal(tj) {
				return ti.Before(tj)
			}
			if oki != okj {
				return oki
			}
			if runs[i].InputIndex != runs[j].InputIndex {
				return runs[i].InputIndex < runs[j].InputIndex
			}
			return runs[i].Source < runs[j].Source
		})

		hc := HistoricalComparison{
			ArtifactName:   displayArtifact[gk],
			SourceRevision: displayRev[gk],
			RunCount:       len(runs),
		}

		runs[0].VerdictTransition = TransitionNew
		var changes []string
		for i := 1; i < len(runs); i++ {
			prev := runs[i-1]
			curr := &runs[i]

			// Verdict transition
			prevRank := verdictHealthRank(prev.Verdict)
			currRank := verdictHealthRank(curr.Verdict)
			switch {
			case curr.Verdict == prev.Verdict:
				curr.VerdictTransition = TransitionUnchanged
			case currRank < prevRank:
				curr.VerdictTransition = TransitionRegressed
				hc.RegressionCount++
				changes = append(changes, fmt.Sprintf("State regressed: %s -> %s", prev.Verdict, curr.Verdict))
			default:
				curr.VerdictTransition = TransitionImproved
				changes = append(changes, fmt.Sprintf("State improved: %s -> %s", prev.Verdict, curr.Verdict))
			}

			// Digest flip
			if prev.ArtifactSHA256 != "" && curr.ArtifactSHA256 != "" && prev.ArtifactSHA256 != curr.ArtifactSHA256 {
				curr.DigestFlippedFromPrev = true
				hc.DigestFlip = true
				hc.DigestFlipCount++
				changes = append(changes, fmt.Sprintf("Digest flipped: %s -> %s", shortHex(prev.ArtifactSHA256, 12), shortHex(curr.ArtifactSHA256, 12)))
			}

			// Method / method policy change
			methodDiff := prev.Method != "" && curr.Method != "" && prev.Method != curr.Method
			policyDiff := prev.MethodPolicySHA256 != "" && curr.MethodPolicySHA256 != "" && prev.MethodPolicySHA256 != curr.MethodPolicySHA256
			if methodDiff || policyDiff {
				curr.MethodChangedFromPrev = true
				hc.MethodChanged = true
				if methodDiff {
					changes = append(changes, fmt.Sprintf("Method changed: %s -> %s", prev.Method, curr.Method))
				} else {
					changes = append(changes, fmt.Sprintf("Method policy digest changed: %s -> %s", shortHex(prev.MethodPolicySHA256, 12), shortHex(curr.MethodPolicySHA256, 12)))
				}
			}

			// Environment change
			envDigestDiff := prev.EnvironmentDigest != "" && curr.EnvironmentDigest != "" && prev.EnvironmentDigest != curr.EnvironmentDigest
			envSummaryDiff := prev.EnvironmentSummary != "" && curr.EnvironmentSummary != "" && prev.EnvironmentSummary != curr.EnvironmentSummary
			if envDigestDiff || envSummaryDiff {
				curr.EnvironmentChangedFromPrev = true
				hc.EnvironmentChanged = true
				prevLabel := firstNonEmpty(prev.EnvironmentSummary, shortHex(prev.EnvironmentDigest, 12))
				currLabel := firstNonEmpty(curr.EnvironmentSummary, shortHex(curr.EnvironmentDigest, 12))
				changes = append(changes, fmt.Sprintf("Environment changed: %s -> %s", prevLabel, currLabel))
			}
		}

		latest := runs[len(runs)-1]
		hc.LatestVerdict = latest.Verdict
		hc.LatestSHA256 = latest.ArtifactSHA256
		hc.LatestMethod = latest.Method
		hc.LatestEnvironment = firstNonEmpty(latest.EnvironmentSummary, shortHex(latest.EnvironmentDigest, 12))
		hc.Records = runs
		hc.Changes = changes

		if len(runs) == 1 {
			hc.Transition = TransitionNew
		} else {
			prev := runs[len(runs)-2]
			hc.PreviousVerdict = prev.Verdict
			hc.PreviousSHA256 = prev.ArtifactSHA256
			hc.PreviousMethod = prev.Method
			hc.PreviousEnvironment = firstNonEmpty(prev.EnvironmentSummary, shortHex(prev.EnvironmentDigest, 12))
			hc.Transition = latest.VerdictTransition
			if hc.Transition == TransitionRegressed {
				hc.StateRegression = true
			}
		}
		out = append(out, hc)
	}
	return out
}

func effectiveRunTime(r ReproductionRecord) (time.Time, bool) {
	if t, ok := parseRFC3339Time(r.TimestampUTC); ok {
		return t, true
	}
	if t, ok := parseRFC3339Time(r.IngestedAt); ok {
		return t, true
	}
	return time.Time{}, false
}

func parseRFC3339Time(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}
