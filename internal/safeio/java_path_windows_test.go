//go:build windows

package safeio

import "testing"

func TestContainsNonACPWindowsAPI(t *testing.T) {
	acp, _, _ := procGetACP.Call()
	t.Logf("host GetACP()=%d", acp)

	cases := []struct {
		name string
		s    string
		cp   uintptr
		want bool
	}{
		{"ascii_1252", `C:\tools\spotless-cli.jar`, 1252, false},
		{"latin1_1252", `C:\café\spotless-cli.jar`, 1252, false},
		{"cjk_1252", `D:\业务仓\a.java`, 1252, true},
		{"bestfit_a_macron_1252", "C:\\\u0101\\a.java", 1252, true},
		{"supplementary_1252", "C:\\\U0001F600\\a.java", 1252, true},
		{"cjk_936", `D:\业务仓\a.java`, 936, false},
		{"cjk_utf8", `D:\业务仓\a.java`, cpUTF8, false},
		{"supplementary_utf8", "C:\\\U0001F600\\a.java", cpUTF8, false},
		{"cjk_gb18030", `D:\业务仓\a.java`, cpGB18030, false},
		{"supplementary_gb18030", "C:\\\U0001F600\\a.java", cpGB18030, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := containsNonACPForCodePage(tc.s, tc.cp); got != tc.want {
				t.Fatalf("containsNonACPForCodePage(%q, %d)=%v want %v", tc.s, tc.cp, got, tc.want)
			}
		})
	}

	if HasNonACPPath("", `C:\repo\a.java`) {
		t.Fatal("expected ASCII paths to return false from HasNonACPPath")
	}
	if acp == 1252 && !HasNonACPPath(`C:\repo`, `D:\业务仓`) {
		t.Fatal("expected CJK path to return true on Cp1252 host")
	}
}
