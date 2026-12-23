package fastcheck

import (
	"bytes"
	"strings"
	"testing"

	"xiezhi/internal/config"
	"xiezhi/internal/verdict"
)

func TestFastcheckBoundsAndRules(t *testing.T) {
	cfg := config.Default()

	okLine := append(bytes.Repeat([]byte("a"), 1023), '\n')
	okBuf := bytes.Repeat(okLine, MaxFileBytes/len(okLine))
	repOK := Check([]FileChange{{Action: "M", NewPath: "a.txt", Content: okBuf, HasData: true, Size: int64(len(okBuf))}}, cfg)
	if repOK.Status != verdict.StatusPass || repOK.ExecutedCount != 1 {
		t.Fatalf("expected PASS at exact limit, got %+v", repOK)
	}
	overBuf := append(append([]byte{}, okBuf...), 'a')
	repOver := Check([]FileChange{{Action: "M", NewPath: "a.txt", Content: overBuf, HasData: true, Size: int64(len(overBuf))}}, cfg)
	if repOver.Status != verdict.StatusUncovered || repOver.ExecutedCount != 0 || repOver.SkippedCount != 1 {
		t.Fatalf("expected UNCOVERED with Executed=0 Skipped=1 at limit+1, got %+v", repOver)
	}

	// Giant single line triggers UNCOVERED.
	longLine := bytes.Repeat([]byte("x"), MaxLineBytes+10)
	repLine := Check([]FileChange{{Action: "M", NewPath: "long.txt", Content: longLine, HasData: true, Size: int64(len(longLine))}}, cfg)
	if repLine.Status != verdict.StatusUncovered {
		t.Fatalf("expected UNCOVERED for giant line, got %+v", repLine)
	}

	// Domain at root matches segment (including static import); mydomain does not.
	repDom := Check([]FileChange{{Action: "A", NewPath: "domain/Emp.java", Content: []byte("import static org.springframework.util.Assert.notNull;\nclass Emp{}"), HasData: true, Size: 70}}, cfg)
	if repDom.Status != verdict.StatusUncovered || len(repDom.Findings) == 0 {
		t.Fatalf("expected domain boundary finding for static import, got %+v", repDom)
	}
	repMyDom := Check([]FileChange{{Action: "A", NewPath: "mydomain/Emp.java", Content: []byte("import org.springframework.stereotype.Service;\nclass Emp{}"), HasData: true, Size: 60}}, cfg)
	if repMyDom.Status != verdict.StatusPass {
		t.Fatalf("mydomain should not trigger domain boundary: %+v", repMyDom)
	}

	// MyBatis DOCTYPE valid; commented ${} ignored; CharData and attr ${} flagged.
	validMapper := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="x">
  <!-- ignore ${commented} -->
  <select id="s">SELECT * FROM t WHERE id = #{id}</select>
</mapper>`
	repMOK := Check([]FileChange{{Action: "M", NewPath: "EmpMapper.xml", Content: []byte(validMapper), HasData: true, Size: int64(len(validMapper))}}, cfg)
	if repMOK.Status != verdict.StatusPass || len(repMOK.Hints) == 0 {
		t.Fatalf("valid MyBatis mapper should pass with hint, got %+v", repMOK)
	}
	attrMapper := `<mapper><select id="s" orderBy="${col}">SELECT 1</select></mapper>`
	repAttr := Check([]FileChange{{Action: "M", NewPath: "EmpMapper.xml", Content: []byte(attrMapper), HasData: true, Size: int64(len(attrMapper))}}, cfg)
	if repAttr.Status != verdict.StatusUncovered {
		t.Fatalf("expected ${} in XML attr flagged, got %+v", repAttr)
	}

	// Undeclared HTML entity rejected under strict XML.
	htmlEnt := `<root>&nbsp;</root>`
	repEnt := Check([]FileChange{{Action: "M", NewPath: "e.xml", Content: []byte(htmlEnt), HasData: true, Size: int64(len(htmlEnt))}}, cfg)
	if repEnt.Status != verdict.StatusViolation {
		t.Fatalf("expected undeclared &nbsp; VIOLATION, got %+v", repEnt)
	}

	// Deep JSON must be UNCOVERED (limit), NOT VIOLATION!
	deepJSON := strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat(`}`, 70)
	repDeep := Check([]FileChange{{Action: "M", NewPath: "d.json", Content: []byte(deepJSON), HasData: true, Size: int64(len(deepJSON))}}, cfg)
	if repDeep.Status != verdict.StatusUncovered {
		t.Fatalf("expected deep JSON UNCOVERED, got %+v", repDeep)
	}

	// Bare token and quoted JSON api_key detected and redacted; raw filename not leaked.
	credContent := "token = \"abcdefghij123456\"\n{\"api_key\": \"synthkey987654\"}\n"
	repCred := Check([]FileChange{{Action: "A", NewPath: "src/SYNTH_FILE_MARKER.txt", Content: []byte(credContent), HasData: true, Size: int64(len(credContent))}}, cfg)
	if len(repCred.Findings) < 2 {
		t.Fatalf("expected both token and quoted api_key findings, got %+v", repCred)
	}
	for _, f := range repCred.Findings {
		if strings.Contains(f.FileRef, "SYNTH_FILE_MARKER") || strings.Contains(f.Message, "abcdefghij") {
			t.Fatalf("sensitive marker leaked: %+v", f)
		}
	}

	// Multi-root XML flagged as VIOLATION.
	multiRoot := `<a/><b/>`
	repMulti := Check([]FileChange{{Action: "M", NewPath: "bad.xml", Content: []byte(multiRoot), HasData: true, Size: int64(len(multiRoot))}}, cfg)
	if repMulti.Status != verdict.StatusViolation {
		t.Fatalf("expected multi-root XML VIOLATION, got %+v", repMulti)
	}

	// Renaming protected migration SQL out of protected dir is VIOLATION even without Content.
	repRen := Check([]FileChange{{
		Action:  "R",
		OldPath: "svc/src/main/resources/db/migration/V1__init.sql",
		NewPath: "svc/tmp/V1__init.sql",
	}}, cfg)
	if repRen.Status != verdict.StatusViolation {
		t.Fatalf("expected rename out of protected dir VIOLATION, got %+v", repRen)
	}
}
