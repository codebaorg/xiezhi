package io.xzhi.spotless;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CliTest {
    @TempDir
    Path tempDir;

    private Path repo;
    private Path formatterXml;

    private record Result(int rc, String out, String err) {}

    @BeforeEach
    void setUp() throws IOException {
        repo = Files.createDirectories(tempDir.resolve("repo"));
        formatterXml = tempDir.resolve("eclipse-formatter.xml");
        try (InputStream in = getClass().getResourceAsStream("/eclipse-formatter.xml")) {
            Files.copy(in, formatterXml);
        }
    }

    private Result runCli(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int rc = new Cli().run(args,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Result(rc, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private void writeJava(String relative, String content) throws IOException {
        Path file = repo.resolve(relative);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content, StandardCharsets.UTF_8);
    }

    private Path writeFilesList(String name, String... lines) throws IOException {
        Path file = tempDir.resolve(name);
        Files.writeString(file, String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
        return file;
    }

    private String[] args(String mode, Path filesFrom, Path report, String... extra) {
        List<String> args = new java.util.ArrayList<>();
        args.add("--mode=" + mode);
        args.add("--repo-root=" + repo);
        args.add("--formatter-xml=" + formatterXml);
        args.add("--import-order=java,javax,org,com,");
        args.add("--remove-unused-imports");
        args.add("--files-from=" + filesFrom);
        args.add("--report=" + report);
        args.addAll(List.of(extra));
        return args.toArray(String[]::new);
    }

    @Test
    void checkAndApplyRealFixturesWithSpecialPathsAndLineEndings() throws IOException {
        String legacy = "package com.example.app;\n\nimport java.util.function.Function;\n"
                + "import java.util.List;\nimport java.util.ArrayList;\nimport javax.annotation.Resource;\n\n"
                + "@Deprecated\npublic class Legacy8 {\n"
                + "    public List<String> run(List<String> input) {\n"
                + "        Function<String,String> f = (x) -> x.trim();\n"
                + "        List<String> out = new ArrayList<>();\n"
                + "        input.forEach(f::apply);\n        return out;\n    }\n}\n";
        String modern = "package com.example.app;\n\nimport java.util.*;\nimport com.example.app.Legacy8;\n\n"
                + "@SuppressWarnings(\"unused\")\npublic record Modern21(int id, String name) {\n"
                + "    public String describe() {\n"
                + "        String text = \"\"\"\n                hello %s\n                \"\"\";\n"
                + "        return text.formatted(name);\n    }\n}\n";
        writeJava("src/main/java/com/example/app/Legacy8.java", legacy);
        writeJava("src/main/java/com/example/app/space dir/Modern21.java", modern);
        writeJava("src/main/java/com/example/app/Foo[1].java",
                "package com.example.app;\npublic class Foo1{\n  public int answer(int a,int b){return a+b;}\n}\n");
        Path files = writeFilesList("files.txt",
                "src/main/java/com/example/app/Legacy8.java",
                "src/main/java/com/example/app/space dir/Modern21.java",
                "src/main/java/com/example/app/Foo[1].java");
        Path checkReport = tempDir.resolve("out/check.json");
        Result check = runCli(args("check", files, checkReport));
        assertEquals(1, check.rc(), check.err());
        assertTrue(check.out().contains("status=VIOLATION"));
        String checkJson = Files.readString(checkReport, StandardCharsets.UTF_8);
        assertTrue(checkJson.contains("\"status\": \"VIOLATION\""));
        assertTrue(checkJson.contains("\"executed_count\": 3"));
        assertTrue(checkJson.contains("src/main/java/com/example/app/Foo[1].java"));
        assertTrue(checkJson.contains("src/main/java/com/example/app/space dir/Modern21.java"));
        assertTrue(checkJson.contains("\"violation_files\": [\n"));
        assertFalse(checkJson.contains("class Legacy8"));
        assertFalse(check.out().contains("class Legacy8"));

        assertEquals(legacy, Files.readString(repo.resolve("src/main/java/com/example/app/Legacy8.java")));
        assertEquals(modern, Files.readString(repo.resolve("src/main/java/com/example/app/space dir/Modern21.java")));

        Result apply = runCli(args("apply", files, tempDir.resolve("out/apply.json")));
        assertEquals(0, apply.rc(), apply.err());
        assertTrue(apply.out().contains("status=PASS"));
        String fixed = Files.readString(repo.resolve("src/main/java/com/example/app/Legacy8.java"));
        assertFalse(fixed.contains("javax.annotation.Resource"));
        assertTrue(fixed.contains("import java.util.ArrayList;"));
        assertTrue(fixed.indexOf("import java.util.ArrayList;") < fixed.indexOf("import java.util.List;"));
        assertTrue(Files.readString(repo.resolve("src/main/java/com/example/app/Foo[1].java"))
                .contains("return a + b;"));

        Path recheckReport = tempDir.resolve("out/recheck.json");
        Result recheck = runCli(args("check", files, recheckReport));
        assertEquals(0, recheck.rc(), recheck.err());
        String recheckJson = Files.readString(recheckReport, StandardCharsets.UTF_8);
        assertTrue(recheckJson.contains("\"status\": \"PASS\""));
        assertTrue(recheckJson.contains("\"violation_files\": []"));
    }

    @Test
    void applyPreservesCrlf() throws IOException {
        Path crlf = repo.resolve("src/Crlf.java");
        Files.createDirectories(crlf.getParent());
        byte[] original = "package p;\r\n\r\npublic class Crlf{\r\n  int x=1;\r\n}\r\n"
                .getBytes(StandardCharsets.UTF_8);
        Files.write(crlf, original);
        Path files = writeFilesList("crlf-files.txt", "src/Crlf.java");
        Result result = runCli(args("apply", files, tempDir.resolve("out/crlf.json")));
        assertEquals(0, result.rc(), result.err());
        byte[] applied = Files.readAllBytes(crlf);
        int crlfCount = 0;
        int lfCount = 0;
        for (int i = 0; i < applied.length; i++) {
            if (applied[i] == '\n') {
                lfCount++;
                if (i > 0 && applied[i - 1] == '\r') {
                    crlfCount++;
                }
            }
        }
        assertTrue(crlfCount > 0);
        assertEquals(lfCount, crlfCount);
        assertTrue(new String(applied, StandardCharsets.UTF_8).contains("int x = 1;"));
    }

    @Test
    void rejectsReportInsideRepoRoot() throws IOException {
        Path pom = repo.resolve("pom.xml");
        Files.writeString(pom, "<project>KEEP-POM</project>\n", StandardCharsets.UTF_8);
        writeJava("src/A.java", "package p;\nclass A{int x=1;}\n");
        Path files = writeFilesList("files.txt", "src/A.java");

        Result direct = runCli(args("check", files, pom));
        assertEquals(2, direct.rc());
        assertTrue(direct.err().contains("report_inside_repo_root"), direct.err());
        assertEquals("<project>KEEP-POM</project>\n", Files.readString(pom, StandardCharsets.UTF_8));

        Path nestedReport = repo.resolve("sub/report.json");
        Result nested = runCli(args("check", files, nestedReport));
        assertEquals(2, nested.rc());
        assertTrue(nested.err().contains("report_inside_repo_root"), nested.err());
        assertFalse(Files.exists(nestedReport));

        // Symlinked parent pointing into the repository must be rejected too.
        Path link = tempDir.resolve("link-to-repo");
        Files.createSymbolicLink(link, repo);
        Result viaSymlink = runCli(args("check", files, link.resolve("pom.xml")));
        assertEquals(2, viaSymlink.rc());
        assertTrue(viaSymlink.err().contains("report_inside_repo_root"), viaSymlink.err());
        assertEquals("<project>KEEP-POM</project>\n", Files.readString(pom, StandardCharsets.UTF_8));
    }

    @Test
    void rejectsReportPathContainingDotDot() throws IOException {
        writeJava("src/A.java", "package p;\nclass A{int x=1;}\n");
        Path files = writeFilesList("files.txt", "src/A.java");
        Path reportWithDotDot = tempDir.resolve("out/../report.json");
        Result result = runCli(args("check", files, reportWithDotDot));
        assertEquals(2, result.rc());
        assertTrue(result.err().contains("invalid_report_path"), result.err());
        assertFalse(Files.exists(tempDir.resolve("report.json")));
    }

    @Test
    void rejectsSymlinkReportTargetAndParent() throws IOException {
        writeJava("src/A.java", "package p;\nclass A {}\n");
        Path files = writeFilesList("files.txt", "src/A.java");
        Path outDir = Files.createDirectories(tempDir.resolve("real-out"));
        Path victim = tempDir.resolve("victim.txt");
        Files.writeString(victim, "VICTIM-KEEP", StandardCharsets.UTF_8);
        Path linkTarget = outDir.resolve("report.json");
        Files.createSymbolicLink(linkTarget, victim);

        Result targetResult = runCli(args("check", files, linkTarget));
        assertEquals(2, targetResult.rc());
        assertTrue(targetResult.err().contains("report_target_symlink"), targetResult.err());
        assertTrue(Files.isSymbolicLink(linkTarget));
        assertEquals("VICTIM-KEEP", Files.readString(victim, StandardCharsets.UTF_8));

        Path realDir = Files.createDirectories(tempDir.resolve("real-parent"));
        Path linkParent = tempDir.resolve("link-parent");
        Files.createSymbolicLink(linkParent, realDir);
        Result parentResult = runCli(args("check", files, linkParent.resolve("report.json")));
        assertEquals(2, parentResult.rc());
        assertTrue(parentResult.err().contains("report_parent_symlink"), parentResult.err());
        assertFalse(Files.exists(realDir.resolve("report.json")));

        Path directoryTarget = Files.createDirectories(tempDir.resolve("dir-target"));
        Result dirResult = runCli(args("check", files, directoryTarget));
        assertEquals(2, dirResult.rc());
        assertTrue(dirResult.err().contains("report_target_not_regular"), dirResult.err());
    }

    @Test
    void reportWriteAtomicDirectRejectsSymlinkAndNonRegularTargets() throws IOException {
        Report report = new Report();
        report.status = "PASS";
        report.reason = "all_files_formatted";
        Path outDir = Files.createDirectories(tempDir.resolve("direct-out"));
        Path victim = tempDir.resolve("direct-victim.txt");
        Files.writeString(victim, "KEEP", StandardCharsets.UTF_8);
        Path linkTarget = outDir.resolve("report.json");
        Files.createSymbolicLink(linkTarget, victim);
        assertEquals("report_target_symlink", Report.writeAtomic(linkTarget, report));
        assertTrue(Files.isSymbolicLink(linkTarget));
        assertEquals("KEEP", Files.readString(victim, StandardCharsets.UTF_8));

        Path realDir = Files.createDirectories(tempDir.resolve("direct-real"));
        Path linkParent = tempDir.resolve("direct-link");
        Files.createSymbolicLink(linkParent, realDir);
        assertEquals("report_parent_symlink", Report.writeAtomic(linkParent.resolve("report.json"), report));
        assertFalse(Files.exists(realDir.resolve("report.json")));

        Path dirTarget = Files.createDirectories(tempDir.resolve("direct-dir"));
        assertEquals("report_target_not_regular", Report.writeAtomic(dirTarget, report));

        Path ok = outDir.resolve("ok.json");
        assertEquals(null, Report.writeAtomic(ok, report));
        assertTrue(Files.readString(ok, StandardCharsets.UTF_8).contains("\"status\": \"PASS\""));
    }

    @Test
    void rejectsDotDotSegmentsBeforeNormalize() throws IOException {
        Path file = repo.resolve("src/A.java");
        Files.createDirectories(file.getParent());
        Files.writeString(file, "package p;\nclass A{int x=1;}\n", StandardCharsets.UTF_8);
        Files.createDirectories(repo.resolve("sub"));
        String original = Files.readString(file, StandardCharsets.UTF_8);

        Path files = writeFilesList("dots.txt", "sub/../src/A.java");
        Result relative = runCli(args("check", files, tempDir.resolve("out/dots.json")));
        assertEquals(2, relative.rc());
        assertTrue(relative.err().contains("path_outside_repo_root"), relative.err());
        String report = Files.readString(tempDir.resolve("out/dots.json"), StandardCharsets.UTF_8);
        assertTrue(report.contains("\"status\": \"ERROR\""));
        assertTrue(report.contains("sub/../src/A.java"));
        assertEquals(original, Files.readString(file, StandardCharsets.UTF_8));

        String absoluteWithDotDot = repo.resolve("sub").resolve("..").resolve("src/A.java").toString();
        Path files2 = writeFilesList("dots-abs.txt", absoluteWithDotDot);
        Result absolute = runCli(args("check", files2, tempDir.resolve("out/dots-abs.json")));
        assertEquals(2, absolute.rc());
        assertTrue(absolute.err().contains("path_outside_repo_root"), absolute.err());
        assertEquals(original, Files.readString(file, StandardCharsets.UTF_8));
    }

    @Test
    void rejectsSymlinkInputsAndIntermediateDirectories() throws IOException {
        Path outside = Files.createDirectories(tempDir.resolve("outside"));
        Path evil = outside.resolve("Evil.java");
        String original = "package p;\nclass Evil{int x=1;}\n";
        Files.writeString(evil, original, StandardCharsets.UTF_8);
        Files.createDirectories(repo.resolve("src/main/java/com/example/app"));
        Path linkDir = repo.resolve("src/main/java/com/example/app/linkdir");
        Files.createSymbolicLink(linkDir, outside);
        Path files = writeFilesList("symlink-dir.txt", "src/main/java/com/example/app/linkdir/Evil.java");
        Result dirResult = runCli(args("check", files, tempDir.resolve("out/symlink-dir.json")));
        assertEquals(2, dirResult.rc());
        assertTrue(dirResult.err().contains("symlink_not_allowed"), dirResult.err());
        assertEquals(original, Files.readString(evil, StandardCharsets.UTF_8));

        Path linkFile = repo.resolve("src/main/java/com/example/app/Evil.java");
        Files.createSymbolicLink(linkFile, evil);
        Path files2 = writeFilesList("symlink-file.txt", "src/main/java/com/example/app/Evil.java");
        Result fileResult = runCli(args("check", files2, tempDir.resolve("out/symlink-file.json")));
        assertEquals(2, fileResult.rc());
        assertTrue(fileResult.err().contains("symlink_not_allowed"), fileResult.err());
        assertEquals(original, Files.readString(evil, StandardCharsets.UTF_8));
    }

    @Test
    void rejectsOversizedSourceFile() throws IOException {
        Path big = repo.resolve("src/Big.java");
        Files.createDirectories(big.getParent());
        try (FileChannel channel = FileChannel.open(big,
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            channel.write(ByteBuffer.wrap("class Big{}\n".getBytes(StandardCharsets.UTF_8)));
            channel.position(8L * 1024 * 1024);
            channel.write(ByteBuffer.wrap(new byte[] {0}));
        }
        Path files = writeFilesList("big.txt", "src/Big.java");
        Result result = runCli(args("check", files, tempDir.resolve("out/big.json")));
        assertEquals(2, result.rc());
        assertTrue(result.err().contains("file_too_large"), result.err());
        String report = Files.readString(tempDir.resolve("out/big.json"), StandardCharsets.UTF_8);
        assertTrue(report.contains("src/Big.java"));
    }

    @Test
    void rejectsEmptyFileList() throws IOException {
        Path files = Files.writeString(tempDir.resolve("empty.txt"), "\n  \n", StandardCharsets.UTF_8);
        Result result = runCli(args("check", files, tempDir.resolve("out/empty.json")));
        assertEquals(2, result.rc());
        assertTrue(result.err().contains("empty_file_list"), result.err());
        assertTrue(Files.readString(tempDir.resolve("out/empty.json"), StandardCharsets.UTF_8)
                .contains("\"reason\": \"empty_file_list\""));
    }
}
