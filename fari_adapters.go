package legatus

import (
	"github.com/WillBeebe/legatus/internal/farirepro"
)

func toF5ReproRecord(r ReproductionRecord) farirepro.ReproRecordF5 {
	return farirepro.ReproRecordF5{
		Source:                     fitF5UTF8(r.Source, 512),
		Project:                    fitF5UTF8(r.Project, 256),
		IngestedAt:                 fitF5UTF8(r.IngestedAt, 64),
		ArtifactName:               fitF5UTF8(r.ArtifactName, 512),
		ArtifactSha256:             fitF5UTF8(r.ArtifactSHA256, 128),
		SourceRevision:             fitF5UTF8(r.SourceRevision, 256),
		RecipeDigest:               fitF5UTF8(r.RecipeDigest, 128),
		Method:                     fitF5UTF8(r.Method, 128),
		Verdict:                    fitF5UTF8(r.Verdict, 64),
		QuorumK:                    int64(r.QuorumK),
		QuorumN:                    int64(r.QuorumN),
		DistinctOperators:          int64(r.DistinctOperators),
		DistinctHosts:              int64(r.DistinctHosts),
		CapsuleSha256:              fitF5UTF8(r.CapsuleSHA256, 128),
		Signers:                    capF5Slice(r.Signers, 64, 256),
		TimestampUtc:               fitF5UTF8(r.TimestampUTC, 64),
		ReportKind:                 fitF5UTF8(r.ReportKind, 128),
		MethodPolicySha256:         fitF5UTF8(r.MethodPolicySHA256, 128),
		ValidCount:                 int64(r.ValidCount),
		AgreeingCount:              int64(r.AgreeingCount),
		MinDistinctOperators:       int64(r.MinDistinctOperators),
		MinDistinctHosts:           int64(r.MinDistinctHosts),
		DistinctSigners:            int64(r.DistinctSigners),
		IndependenceStatus:         fitF5UTF8(r.IndependenceStatus, 64),
		DisclosureMode:             fitF5UTF8(r.DisclosureMode, 64),
		DisclosurePolicyMode:       fitF5UTF8(r.DisclosurePolicyMode, 64),
		RedactedCount:              int64(r.RedactedCount),
		EncryptedCount:             int64(r.EncryptedCount),
		EntryCount:                 int64(r.EntryCount),
		CapsuleId:                  fitF5UTF8(r.CapsuleID, 256),
		ParentCapsuleSha256:        fitF5UTF8(r.ParentCapsuleSHA256, 128),
		TreeSha256:                 fitF5UTF8(r.TreeSHA256, 128),
		SealSignerId:               fitF5UTF8(r.SealSignerID, 256),
		SealVerified:               r.SealVerified,
		ExpiresAtUtc:               fitF5UTF8(r.ExpiresAtUTC, 64),
		EnvironmentDigest:          fitF5UTF8(r.EnvironmentDigest, 128),
		EnvironmentSummary:         fitF5UTF8(r.EnvironmentSummary, 512),
		SecondarySha256:            fitF5UTF8(r.SecondarySHA256, 128),
		ReasonCodes:                capF5Slice(r.ReasonCodes, 64, 128),
		Summary:                    fitF5UTF8(r.Summary, 1024),
		InputIndex:                 int64(r.InputIndex),
		VerdictTransition:          fitF5UTF8(r.VerdictTransition, 64),
		DigestFlippedFromPrev:      r.DigestFlippedFromPrev,
		MethodChangedFromPrev:      r.MethodChangedFromPrev,
		EnvironmentChangedFromPrev: r.EnvironmentChangedFromPrev,
		SearchIndex:                fitF5UTF8(r.SearchIndex, 4096),
	}
}

func capF5Slice(in []string, maxElems, maxStr int) []string {
	if len(in) == 0 {
		return nil
	}
	n := len(in)
	if n > maxElems {
		n = maxElems
	}
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = fitF5UTF8(in[i], maxStr)
	}
	return out
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}
