package legatus

import (
	"sort"
	"strings"
	"time"

	"github.com/WillBeebe/legatus/internal/farirepro"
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
	return IsValidVerdict(fitF5UTF8(v, 64))
}

func normalizeVerdict(raw string) string {
	v, err := farirepro.TryReproNormalizeVerdict(fitF5UTF8(strings.TrimSpace(raw), 64))
	if err != nil {
		return ""
	}
	return v
}

// verdictHealthRank assigns a total health order across the 8 lifecycle states so
// historical transitions classify improvements and regressions deterministically.
func verdictHealthRank(v string) int {
	return int(VerdictHealthRank(fitF5UTF8(v, 64)))
}

func verdictLabel(v string) string {
	return VerdictLabel(fitF5UTF8(v, 64))
}

func verdictSymbol(v string) string {
	return VerdictSymbol(fitF5UTF8(v, 64))
}

// verdictCSSClass returns a strictly whitelisted CSS class token for v.
func verdictCSSClass(v string) string {
	return VerdictCssClass(fitF5UTF8(v, 64))
}

// VerdictLabel returns the uppercase display label for the record's verdict.
func (r ReproductionRecord) VerdictLabel() string { return verdictLabel(r.Verdict) }

// VerdictSymbol returns the non-color visual indicator for the record's verdict.
func (r ReproductionRecord) VerdictSymbol() string { return verdictSymbol(r.Verdict) }

// VerdictClass returns a strictly whitelisted CSS class token for the verdict.
func (r ReproductionRecord) VerdictClass() string { return verdictCSSClass(r.Verdict) }

// DisplayTarget returns the primary artifact or target identifier for display.
func (r ReproductionRecord) DisplayTarget() string {
	v, err := farirepro.TryReproDisplayTarget(
		fitF5UTF8(r.ArtifactName, 512), fitF5UTF8(r.CapsuleID, 512),
		fitF5UTF8(r.SourceRevision, 512), fitF5UTF8(r.Project, 512),
	)
	if err != nil {
		return firstNonEmpty(r.ArtifactName, r.CapsuleID, r.SourceRevision, r.Project)
	}
	return v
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
	v, err := farirepro.TryReproEffectiveTime(fitF5UTF8(r.TimestampUTC, 64), fitF5UTF8(r.IngestedAt, 64))
	if err != nil {
		return firstNonEmpty(r.TimestampUTC, r.IngestedAt)
	}
	return v
}

// HasQuorum reports whether this record carries k-of-n quorum metadata.
func (r ReproductionRecord) HasQuorum() bool {
	return HasQuorum(int64(r.QuorumK), int64(r.QuorumN))
}

// QuorumSatisfied reports whether this record satisfied a k-of-n quorum policy.
func (r ReproductionRecord) QuorumSatisfied() bool {
	return QuorumSatisfied(int64(r.QuorumK), int64(r.AgreeingCount), fitF5UTF8(r.Verdict, 64))
}

// QuorumBadge returns a concise k/n quorum badge string.
func (r ReproductionRecord) QuorumBadge() string {
	v, err := farirepro.TryReproQuorumBadge(int64(r.QuorumK), int64(r.QuorumN), int64(r.AgreeingCount), int64(r.ValidCount))
	if err != nil {
		return ""
	}
	return v
}

// QuorumClass returns a whitelisted badge CSS class for quorum display.
func (r ReproductionRecord) QuorumClass() string {
	return QuorumClass(int64(r.QuorumK), int64(r.AgreeingCount), fitF5UTF8(r.Verdict, 64))
}

// IndependenceBadge returns a concise anti-Sybil independence badge label.
func (r ReproductionRecord) IndependenceBadge() string {
	v, err := farirepro.TryReproIndependenceBadge(
		fitF5UTF8(r.IndependenceStatus, 64), int64(r.DistinctOperators),
		int64(r.DistinctHosts), int64(r.DistinctSigners),
	)
	if err != nil {
		return ""
	}
	return v
}

// IndependenceClass returns a whitelisted CSS class for the independence badge.
func (r ReproductionRecord) IndependenceClass() string {
	return IndependenceClass(fitF5UTF8(r.IndependenceStatus, 64))
}

// DisclosureBadge returns a human-readable selective disclosure state badge.
func (r ReproductionRecord) DisclosureBadge() string {
	v, err := farirepro.TryReproDisclosureBadge(
		fitF5UTF8(r.DisclosureMode, 128), int64(r.RedactedCount), int64(r.EncryptedCount),
	)
	if err != nil {
		return ""
	}
	return v
}

// DisclosureClass returns a whitelisted CSS class for the selective disclosure badge.
func (r ReproductionRecord) DisclosureClass() string {
	return DisclosureClass(fitF5UTF8(strings.ToLower(strings.TrimSpace(r.DisclosureMode)), 64))
}

// SealBadge returns a concise badge describing .faris capsule seal verification.
func (r ReproductionRecord) SealBadge() string {
	return SealBadge(r.SealVerified, r.CapsuleID != "")
}

// SealClass returns a whitelisted CSS class for the seal badge.
func (r ReproductionRecord) SealClass() string {
	return SealClass(r.SealVerified)
}

// TransitionLabel returns the uppercase display label for a historical transition.
func (h HistoricalComparison) TransitionLabel() string {
	return TransitionLabel(fitF5UTF8(h.Transition, 64))
}

// TransitionClass returns a whitelisted CSS class for the transition badge.
func (h HistoricalComparison) TransitionClass() string {
	return TransitionClass(fitF5UTF8(h.Transition, 64))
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
	v, err := farirepro.TryReproHasChanges(h.DigestFlip, h.StateRegression, h.MethodChanged, h.EnvironmentChanged, int64(len(h.Changes)))
	if err != nil {
		return false
	}
	return v
}

func shortHex(s string, n int) string {
	v, err := farirepro.TryReproShortHex(fitF5UTF8(s, 1024), int64(n))
	if err != nil {
		panic(err)
	}
	return v
}

// SummarizeReproductions computes aggregate counts across all 8 Speculum verdicts
// and quorum-satisfied evaluations. Returns nil when records is empty.
func SummarizeReproductions(records []ReproductionRecord) *ReproductionSummary {
	if len(records) == 0 {
		return nil
	}
	acc := EmptyReproSummaryAcc()
	for _, r := range records {
		acc = StepReproSummary(acc, fitF5UTF8(r.Verdict, 64), r.QuorumSatisfied())
	}
	return &ReproductionSummary{
		Total:          int(acc.Total),
		Reproduced:     int(acc.Reproduced),
		SignedMismatch: int(acc.SignedMismatch),
		Unverifiable:   int(acc.Unverifiable),
		Unavailable:    int(acc.Unavailable),
		Inconclusive:   int(acc.Inconclusive),
		Stale:          int(acc.Stale),
		Expired:        int(acc.Expired),
		Revoked:        int(acc.Revoked),
		QuorumMet:      int(acc.QuorumMet),
	}
}

// BuildHistoricalComparisons groups reproduction records by (ArtifactName, SourceRevision),
// orders each target's runs chronologically, and highlights digest flips, state
// regressions/improvements, and method or environment drift across runs.
func BuildHistoricalComparisons(records []ReproductionRecord) []HistoricalComparison {
	if len(records) == 0 {
		return nil
	}
	type keyedRun struct {
		orig ReproductionRecord
		f5   farirepro.ReproRecordF5
		key  farirepro.ReproRunSortKeyF5
	}
	type histGroup struct {
		artLower string
		revLower string
		artName  string
		srcRev   string
		runs     []keyedRun
	}
	byKey := make(map[string]*histGroup)
	groups := make([]*histGroup, 0)
	for _, r := range records {
		f5Rec := toF5ReproRecord(r)
		gk, err := farirepro.TryReproHistGroupKey(f5Rec)
		if err != nil {
			continue
		}
		sk, err := farirepro.TryReproRunSortKey(f5Rec)
		if err != nil {
			continue
		}
		g, ok := byKey[gk.KeyId]
		if !ok {
			g = &histGroup{
				artLower: gk.ArtLower,
				revLower: gk.RevLower,
				artName:  gk.ArtifactName,
				srcRev:   gk.SourceRevision,
			}
			byKey[gk.KeyId] = g
			groups = append(groups, g)
		}
		g.runs = append(g.runs, keyedRun{orig: r, f5: f5Rec, key: sk})
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].artLower != groups[j].artLower {
			return groups[i].artLower < groups[j].artLower
		}
		if groups[i].artName != groups[j].artName {
			return groups[i].artName < groups[j].artName
		}
		return groups[i].revLower < groups[j].revLower
	})
	out := make([]HistoricalComparison, 0, len(groups))
	for _, g := range groups {
		sort.SliceStable(g.runs, func(i, j int) bool {
			a, b := g.runs[i].key, g.runs[j].key
			if a.HasTime && b.HasTime {
				if a.UnixSec != b.UnixSec {
					return a.UnixSec < b.UnixSec
				}
				if a.Nsec != b.Nsec {
					return a.Nsec < b.Nsec
				}
			} else if a.HasTime != b.HasTime {
				return a.HasTime
			}
			if a.InputIndex != b.InputIndex {
				return a.InputIndex < b.InputIndex
			}
			return a.Source < b.Source
		})
		runs := make([]ReproductionRecord, len(g.runs))
		f5Runs := make([]farirepro.ReproRecordF5, len(g.runs))
		runs[0] = g.runs[0].orig
		runs[0].VerdictTransition = TransitionNew
		f5Runs[0] = g.runs[0].f5
		f5Runs[0].VerdictTransition = TransitionNew
		var acc farirepro.HistAccumF5
		var changes []string
		for i := 1; i < len(g.runs); i++ {
			runs[i] = g.runs[i].orig
			f5Runs[i] = g.runs[i].f5
			fullEnvDiff := runs[i-1].EnvironmentSummary != "" && runs[i].EnvironmentSummary != "" && runs[i-1].EnvironmentSummary != runs[i].EnvironmentSummary
			step, err := farirepro.TryReproHistStepNext(acc, f5Runs[i-1], f5Runs[i], fullEnvDiff)
			if err != nil {
				continue
			}
			acc = step.Acc
			runs[i].VerdictTransition = step.VerdictTransition
			runs[i].DigestFlippedFromPrev = step.DigestFlipped
			runs[i].MethodChangedFromPrev = step.MethodChanged
			runs[i].EnvironmentChangedFromPrev = step.EnvChanged
			f5Runs[i].VerdictTransition = step.VerdictTransition
			changes = append(changes, step.Changes...)
			if step.EnvChanged {
				prevEnv := firstNonEmpty(runs[i-1].EnvironmentSummary, shortHex(runs[i-1].EnvironmentDigest, 12))
				curEnv := firstNonEmpty(runs[i].EnvironmentSummary, shortHex(runs[i].EnvironmentDigest, 12))
				changes = append(changes, "Environment changed: "+prevEnv+" -> "+curEnv)
			}
		}
		var prevLast farirepro.ReproRecordF5
		if len(f5Runs) > 1 {
			prevLast = f5Runs[len(f5Runs)-2]
		}
		sum, err := farirepro.TryReproHistFinalize(
			g.artName, g.srcRev, int64(len(f5Runs)), acc, len(f5Runs) > 1, prevLast, f5Runs[len(f5Runs)-1],
		)
		if err != nil {
			continue
		}
		latestRec := runs[len(runs)-1]
		latestEnv := firstNonEmpty(latestRec.EnvironmentSummary, shortHex(latestRec.EnvironmentDigest, 12))
		prevEnv := ""
		if len(runs) > 1 {
			prevRec := runs[len(runs)-2]
			prevEnv = firstNonEmpty(prevRec.EnvironmentSummary, shortHex(prevRec.EnvironmentDigest, 12))
		}
		out = append(out, HistoricalComparison{
			ArtifactName:        sum.ArtifactName,
			SourceRevision:      sum.SourceRevision,
			LatestVerdict:       sum.LatestVerdict,
			PreviousVerdict:     sum.PreviousVerdict,
			Transition:          sum.Transition,
			RunCount:            int(sum.RunCount),
			Records:             runs,
			LatestSHA256:        sum.LatestSha256,
			PreviousSHA256:      sum.PreviousSha256,
			DigestFlip:          sum.DigestFlip,
			DigestFlipCount:     int(sum.DigestFlipCount),
			StateRegression:     sum.StateRegression,
			RegressionCount:     int(sum.RegressionCount),
			MethodChanged:       sum.MethodChanged,
			LatestMethod:        sum.LatestMethod,
			PreviousMethod:      sum.PreviousMethod,
			EnvironmentChanged:  sum.EnvironmentChanged,
			LatestEnvironment:   latestEnv,
			PreviousEnvironment: prevEnv,
			Changes:             nilIfEmpty(changes),
		})
	}
	return out
}

func parseRFC3339Time(raw string) (time.Time, bool) {
	p, err := farirepro.TryReproParseRfc3339(fitF5UTF8(strings.TrimSpace(raw), 64))
	if err != nil || !p.Ok {
		return time.Time{}, false
	}
	return time.Unix(p.UnixSec, p.Nsec).UTC(), true
}
