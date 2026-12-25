package main

import (
	"encoding/json"
	"flag"
	"io"

	"xiezhi/internal/acceptance"
)

func cmdAcceptance(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("acceptance", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("evidence-dir", "", "trusted CI receipts directory")
	archives := fs.String("artifact-digests", "", "protected target-to-archive-SHA256 JSON")
	rules := fs.String("rules-sha256", "", "verified rules manifest digest")
	binding := fs.String("bindings-sha256", "", "approved fixture binding digest")
	harness := fs.String("harness-sha256", "", "protected acceptance harness digest")
	_ = fs.Bool("json", true, "structured matrix output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *dir == "" || *archives == "" {
		return 2
	}
	digests, err := acceptance.ReadArchiveDigests(*archives)
	if err != nil {
		return writeMachineErr(stdout, "archive_digests_invalid")
	}
	m := acceptance.CheckMatrix(*dir, digests, *rules, *binding, *harness)
	data, _ := json.MarshalIndent(m, "", "  ")
	_, _ = stdout.Write(append(data, '\n'))
	if m.Status != "VERIFIED" {
		return 1
	}
	return 0
}
