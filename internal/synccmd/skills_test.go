package synccmd

import "testing"

func TestIsScriptLikePathRejectsWindowsDangerousExtensionsAndAliases(t *testing.T) {
	blocked := []string{
		"helper.vbs",
		"HELPER.VBS",
		"ui.hta",
		"snapin.msc",
		"run.com",
		"saver.scr",
		"shortcut.lnk",
		"evil.vbs.",
		"evil.hta ",
		"evil.lnk:ads",
		"evil.CMD.",
		"NUL.md",
		"nested/COM1.txt",
		"nested/scripts/readme.md",
	}
	for _, rel := range blocked {
		if !isScriptLikePath(rel) {
			t.Errorf("isScriptLikePath(%q) must be rejected", rel)
		}
	}

	allowed := []string{
		"SKILL.md",
		"references/guide.md",
		"templates/checklist.txt",
	}
	for _, rel := range allowed {
		if isScriptLikePath(rel) {
			t.Errorf("isScriptLikePath(%q) must be allowed", rel)
		}
	}
}
