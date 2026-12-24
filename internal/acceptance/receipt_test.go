package acceptance

import (
	"strings"
	"testing"
)

func goodReceipt() Receipt {
	return Receipt{SchemaVersion: 1, Kind: "real-host", Client: "codex", OS: "linux", Arch: "amd64", ClientVersion: "codex-cli test", RuntimeArchiveSHA256: strings.Repeat("a", 64), HarnessSHA256: strings.Repeat("b", 64), Identity: Identity{ManifestSHA256: strings.Repeat("c", 64), RulesSHA256: strings.Repeat("d", 64), BindingSHA256: strings.Repeat("e", 64), HookSHA256: strings.Repeat("f", 64)}, ProjectTrustChecked: true, DefinitionChangeChecked: true, Events: map[string]Event{"PostToolUse": {Observed: true, FeedbackConsumed: true, StdoutJSON: true}, "Stop": {Observed: true, FeedbackConsumed: true, StdoutJSON: true}}}
}

func TestReceiptNeverPromotesReplayOrStaleIdentity(t *testing.T) {
	expected := goodReceipt()
	if err := Verify(expected, expected.Identity, expected.ClientVersion); err != nil {
		t.Fatal(err)
	}
	replay := expected
	replay.Kind = "replay"
	if Verify(replay, expected.Identity, expected.ClientVersion) == nil {
		t.Fatal("replay accepted")
	}
	stale := expected
	stale.Identity.HookSHA256 = "changed"
	if Verify(stale, expected.Identity, expected.ClientVersion) == nil {
		t.Fatal("stale hooks accepted")
	}
	if Verify(expected, expected.Identity, "new client version") == nil {
		t.Fatal("old host version accepted")
	}
	missing := goodReceipt()
	delete(missing.Events, "Stop")
	if Verify(missing, expected.Identity, expected.ClientVersion) == nil {
		t.Fatal("missing Stop accepted")
	}
	missing = goodReceipt()
	missing.Events["PostToolUse"] = Event{Observed: true, StdoutJSON: true}
	if Verify(missing, expected.Identity, expected.ClientVersion) == nil {
		t.Fatal("unconsumed feedback accepted")
	}
}
