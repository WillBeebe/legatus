package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/legatus"
)

func TestRenderAndValidateWithVerificationMapCLI(t *testing.T) {
	dir := t.TempDir()
	repCur := []byte(`{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"Live signed report","result":{"verdict":"reproduced"}}`)
	repHist := []byte(`{"schema":"agent-report/v1","project":"speculum-archive","status":"ok","summary":"Archived report","result":{"verdict":"reproduced"}}`)
	repUnsigned := []byte(`{"schema":"agent-report/v1","project":"plain","status":"ok","summary":"No signature","result":{}}`)

	curPath := filepath.Join(dir, "current.json")
	histPath := filepath.Join(dir, "historical.json")
	unsPath := filepath.Join(dir, "unsigned.json")
	for p, b := range map[string][]byte{curPath: repCur, histPath: repHist, unsPath: repUnsigned} {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	hashHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	vm := legatus.VerificationMap{
		Schema:         legatus.VerificationMapSchema,
		GeneratedAtUTC: "2026-12-20T12:40:00Z",
		Entries: []legatus.ReportVerification{
			{
				State:        legatus.VerificationCurrent,
				Source:       curPath,
				ReportSHA256: hashHex(repCur),
				ReportSize:   int64(len(repCur)),
				PacketID:     strings.Repeat("1", 64),
				SignerID:     strings.Repeat("2", 64),
			},
			{
				State:        legatus.VerificationHistoricalOnly,
				Source:       histPath,
				ReportSHA256: hashHex(repHist),
				ReportSize:   int64(len(repHist)),
				PacketID:     strings.Repeat("3", 64),
				SignerID:     strings.Repeat("4", 64),
				EarliestUTC:  "2026-12-20T12:03:09.75Z",
				LatestUTC:    "2026-12-20T12:03:20.25Z",
				Witnesses:    2,
			},
		},
	}
	vmBytes, err := json.Marshal(vm)
	if err != nil {
		t.Fatal(err)
	}
	vmPath := filepath.Join(dir, "verification-map.json")
	if err := os.WriteFile(vmPath, vmBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	outHTML := filepath.Join(dir, "dashboard.html")
	var outBuf, errBuf bytes.Buffer
	code := run([]string{"render", "-out", outHTML, "-verification", vmPath, curPath, histPath, unsPath}, nil, &outBuf, &errBuf)
	if code != exitOK {
		t.Fatalf("legatus render exit=%d stderr=%s", code, errBuf.String())
	}
	htmlBytes, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"VERIFIED · CURRENT", "HISTORICAL ONLY", "UNSIGNED", "2026-12-20T12:03:09.75Z"} {
		if !bytes.Contains(htmlBytes, []byte(want)) {
			t.Errorf("rendered dashboard missing %q", want)
		}
	}

	// Validate CLI with -verification emits verification_counts in agent-report/v1 JSON.
	var valOut, valErr bytes.Buffer
	code = run([]string{"validate", "-verification", vmPath, curPath, histPath, unsPath}, nil, &valOut, &valErr)
	if code != exitOK {
		t.Fatalf("legatus validate exit=%d stderr=%s", code, valErr.String())
	}
	var selfRep legatus.Report
	if err := json.Unmarshal(valOut.Bytes(), &selfRep); err != nil {
		t.Fatal(err)
	}
	var res struct {
		VerificationCounts legatus.VerificationCounts `json:"verification_counts"`
	}
	if err := json.Unmarshal(selfRep.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.VerificationCounts.Current != 1 || res.VerificationCounts.HistoricalOnly != 1 || res.VerificationCounts.Unsigned != 1 {
		t.Fatalf("unexpected CLI verification_counts: %+v", res.VerificationCounts)
	}
}
