package io.xzhi.archunit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CliTest {
    @TempDir
    Path tempDir;

    private record Result(int rc, String out, String err) {}

    private static final String CONFIG = """
            {
              "schema_version": 1,
              "base_package": "com.example.app",
              "domain_packages": ["com.example.app.domain"],
              "service_packages": ["com.example.app.service"],
              "infra_packages": ["com.example.app.infra"],
              "forbidden_domain_imports": ["com.example.app.service", "com.example.app.infra"],
              "check_cycles": true
            }
            """;

    private Result runCli(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int rc = new Cli().run(args,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Result(rc, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private Path writeConfig(String json) throws IOException {
        Path file = tempDir.resolve("config-" + System.nanoTime() + ".json");
        Files.writeString(file, json, StandardCharsets.UTF_8);
        return file;
    }

    private void compile(Path classesDir, String classpath, Map<String, String> sources) throws IOException {
        Path sourceDir = Files.createTempDirectory(tempDir, "src-");
        List<String> args = new ArrayList<>(List.of("--release", "21"));
        Files.createDirectories(classesDir);
        args.add("-d");
        args.add(classesDir.toString());
        if (classpath != null) {
            args.add("-cp");
            args.add(classpath);
        }
        for (Map.Entry<String, String> entry : sources.entrySet()) {
            Path file = sourceDir.resolve(entry.getKey());
            Files.createDirectories(file.getParent());
            Files.writeString(file, entry.getValue(), StandardCharsets.UTF_8);
            args.add(file.toString());
        }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "JDK javac is required to run archunit-runner tests");
        ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
        int rc = compiler.run(null, diagnostics, diagnostics, args.toArray(String[]::new));
        assertEquals(0, rc, "javac failed: " + diagnostics.toString(StandardCharsets.UTF_8));
    }

    private static Map<String, String> cleanSources() {
        Map<String, String> sources = new LinkedHashMap<>();
        sources.put("com/example/app/domain/Order.java",
                "package com.example.app.domain;\npublic class Order { public String id() { return \"o\"; } }\n");
        sources.put("com/example/app/service/OrderService.java",
                "package com.example.app.service;\nimport com.example.app.domain.Order;\n"
                        + "public class OrderService { public String handle(Order o) { return o.id(); } }\n");
        sources.put("com/example/app/infra/OrderRepository.java",
                "package com.example.app.infra;\nimport com.example.app.domain.Order;\n"
                        + "public class OrderRepository { public Order load() { return new Order(); } }\n");
        return sources;
    }

    private static Map<String, String> reverseSources() {
        Map<String, String> sources = new LinkedHashMap<>();
        sources.put("com/example/app/domain/Order.java",
                "package com.example.app.domain;\npublic class Order { public String id() { return \"o\"; } }\n");
        sources.put("com/example/app/service/OrderService.java",
                "package com.example.app.service;\nimport com.example.app.domain.Order;\n"
                        + "public class OrderService { public String handle(Order o) { return o.id(); } }\n");
        sources.put("com/example/app/service/ServiceMarker.java",
                "package com.example.app.service;\nimport java.lang.annotation.Retention;\n"
                        + "import java.lang.annotation.RetentionPolicy;\n"
                        + "@Retention(RetentionPolicy.RUNTIME)\npublic @interface ServiceMarker {}\n");
        sources.put("com/example/app/domain/BadOrder.java",
                "package com.example.app.domain;\nimport com.example.app.service.OrderService;\n"
                        + "import com.example.app.service.ServiceMarker;\n"
                        + "@ServiceMarker\npublic class BadOrder extends OrderService {\n"
                        + "  public void leak() { handle(new Order()); }\n}\n");
        return sources;
    }

    /** Returns the comma-separated --classes argument for a clean two-module build. */
    private String compileCleanTwoModules() throws IOException {
        Path domainDir = tempDir.resolve("classes-domain");
        Path serviceInfraDir = tempDir.resolve("classes-service-infra");
        Map<String, String> sources = cleanSources();
        Map<String, String> domainOnly = new LinkedHashMap<>();
        domainOnly.put("com/example/app/domain/Order.java", sources.get("com/example/app/domain/Order.java"));
        compile(domainDir, null, domainOnly);
        Map<String, String> rest = new LinkedHashMap<>();
        rest.put("com/example/app/service/OrderService.java", sources.get("com/example/app/service/OrderService.java"));
        rest.put("com/example/app/infra/OrderRepository.java", sources.get("com/example/app/infra/OrderRepository.java"));
        compile(serviceInfraDir, domainDir.toString(), rest);
        return domainDir + "," + serviceInfraDir;
    }

    private String compileReverse(Path classesDir) throws IOException {
        compile(classesDir, null, reverseSources());
        return classesDir.toString();
    }

    private String compileReverseTwoModules(Path domainDir, Path serviceInfraDir) throws IOException {
        Map<String, String> reverse = reverseSources();
        Map<String, String> domainOnly = new LinkedHashMap<>();
        domainOnly.put("com/example/app/domain/Order.java", reverse.get("com/example/app/domain/Order.java"));
        compile(domainDir, null, domainOnly);
        Map<String, String> rest = new LinkedHashMap<>();
        rest.put("com/example/app/service/OrderService.java", reverse.get("com/example/app/service/OrderService.java"));
        rest.put("com/example/app/service/ServiceMarker.java", reverse.get("com/example/app/service/ServiceMarker.java"));
        rest.put("com/example/app/domain/BadOrder.java", reverse.get("com/example/app/domain/BadOrder.java"));
        compile(serviceInfraDir, domainDir.toString(), rest);
        return domainDir + "," + serviceInfraDir;
    }

    private static String sha256Hex(Path file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(digest.digest(Files.readAllBytes(file)));
    }

    private static Map<String, String> snapshotTree(Path dir) throws Exception {
        Map<String, String> snapshot = new TreeMap<>();
        if (!Files.exists(dir)) {
            return snapshot;
        }
        try (Stream<Path> stream = Files.walk(dir)) {
            for (Path p : (Iterable<Path>) stream::iterator) {
                String rel = dir.relativize(p).toString();
                if (Files.isDirectory(p)) {
                    snapshot.put(rel + "/", "dir");
                } else if (Files.isSymbolicLink(p)) {
                    snapshot.put(rel, "symlink:" + Files.readSymbolicLink(p));
                } else {
                    snapshot.put(rel, sha256Hex(p));
                }
            }
        }
        return snapshot;
    }

    private static void writeBaselineFull(Path baseline) throws IOException {
        Files.createDirectories(baseline);
        Files.writeString(baseline.resolve("domain_forbidden_dependency.txt"),
                "com.example.app.domain.BadOrder -> com.example.app.service.OrderService\n"
                        + "com.example.app.domain.BadOrder -> com.example.app.service.ServiceMarker\n",
                StandardCharsets.UTF_8);
        Files.writeString(baseline.resolve("package_cycle.txt"),
                "package cycle: com.example.app.domain, com.example.app.service\n",
                StandardCharsets.UTF_8);
    }

    @Test
    void cleanLayeredClassesPass() throws Exception {
        String classes = compileCleanTwoModules();
        Path config = writeConfig(CONFIG);
        Path report = tempDir.resolve("out/clean.json");
        Result result = runCli("--classes=" + classes, "--config=" + config, "--report=" + report);
        assertEquals(0, result.rc(), result.err());
        String json = Files.readString(report, StandardCharsets.UTF_8);
        assertTrue(json.contains("\"status\": \"PASS\""));
        assertTrue(json.contains("\"executed_count\": 3"));
        assertTrue(json.contains("\"violations\": []"));
        assertTrue(json.contains("\"missing_shards\": []"));
    }

    @Test
    void reverseDependencyAndPackageCycleViolations() throws Exception {
        String classes = compileReverse(tempDir.resolve("reverse-classes"));
        Path config = writeConfig(CONFIG);
        Path report = tempDir.resolve("out/reverse.json");
        Result result = runCli("--classes=" + classes, "--config=" + config, "--report=" + report);
        assertEquals(1, result.rc(), result.err());
        String json = Files.readString(report, StandardCharsets.UTF_8);
        assertTrue(json.contains("\"status\": \"VIOLATION\""));
        assertTrue(json.contains("\"rule_id\": \"domain_forbidden_dependency\""));
        assertTrue(json.contains("com.example.app.domain.BadOrder -> com.example.app.service.OrderService"));
        assertTrue(json.contains("com.example.app.domain.BadOrder -> com.example.app.service.ServiceMarker"));
        assertTrue(json.contains("\"rule_id\": \"package_cycle\""));
        assertTrue(json.contains("package cycle: com.example.app.domain, com.example.app.service"));
    }

    @Test
    void packageCycleBetweenSubpackagesDetected() throws Exception {
        Map<String, String> sources = new LinkedHashMap<>();
        sources.put("com/example/app/a/Alpha.java",
                "package com.example.app.a;\nimport com.example.app.b.Beta;\n"
                        + "public class Alpha { public Beta make() { return new Beta(); } }\n");
        sources.put("com/example/app/b/Beta.java",
                "package com.example.app.b;\nimport com.example.app.a.Alpha;\n"
                        + "public class Beta { public Alpha make() { return new Alpha(); } }\n");
        Path classes = tempDir.resolve("cycle-classes");
        compile(classes, null, sources);
        Path report = tempDir.resolve("out/cycle.json");
        Result result = runCli("--classes=" + classes, "--config=" + writeConfig(CONFIG),
                "--report=" + report);
        assertEquals(1, result.rc(), result.err());
        String json = Files.readString(report, StandardCharsets.UTF_8);
        assertTrue(json.contains("package cycle: com.example.app.a, com.example.app.b"));
    }

    @Test
    void emptyAndMissingClassesDirsAreUncovered() throws Exception {
        Path empty = Files.createDirectories(tempDir.resolve("empty-classes"));
        Path config = writeConfig(CONFIG);
        Result emptyResult = runCli("--classes=" + empty, "--config=" + config,
                "--report=" + tempDir.resolve("out/empty.json"));
        assertEquals(3, emptyResult.rc(), emptyResult.err());
        String emptyJson = Files.readString(tempDir.resolve("out/empty.json"), StandardCharsets.UTF_8);
        assertTrue(emptyJson.contains("\"status\": \"UNCOVERED\""));
        assertTrue(emptyJson.contains("classes_dir_empty"));
        assertTrue(emptyJson.contains("\"executed_count\": 0"));

        Result missingResult = runCli("--classes=" + tempDir.resolve("no-such-classes"),
                "--config=" + config, "--report=" + tempDir.resolve("out/missing.json"));
        assertEquals(3, missingResult.rc(), missingResult.err());
        String missingJson = Files.readString(tempDir.resolve("out/missing.json"), StandardCharsets.UTF_8);
        assertTrue(missingJson.contains("\"status\": \"UNCOVERED\""));
        assertTrue(missingJson.contains("classes_dir_missing"));
    }

    @Test
    void missingBaselineShardsAreUncoveredAndNeverCreated() throws Exception {
        String classes = compileReverse(tempDir.resolve("baseline-classes"));
        Path config = writeConfig(CONFIG);
        Path baseline = Files.createDirectories(tempDir.resolve("baseline-missing"));
        Files.writeString(baseline.resolve("domain_forbidden_dependency.txt"), "", StandardCharsets.UTF_8);
        Map<String, String> before = snapshotTree(baseline);
        Result result = runCli("--classes=" + classes, "--config=" + config,
                "--baseline-dir=" + baseline, "--report=" + tempDir.resolve("out/missing-shard.json"));
        assertEquals(3, result.rc(), result.err());
        String json = Files.readString(tempDir.resolve("out/missing-shard.json"), StandardCharsets.UTF_8);
        assertTrue(json.contains("\"status\": \"UNCOVERED\""));
        assertTrue(json.contains("missing_baseline_shards"));
        assertTrue(json.contains("\"package_cycle\""));
        assertFalse(Files.exists(baseline.resolve("package_cycle.txt")));
        assertEquals(before, snapshotTree(baseline));

        Path absent = tempDir.resolve("baseline-absent");
        String cleanList = compileCleanTwoModules();
        Result absentResult = runCli("--classes=" + cleanList, "--config=" + config,
                "--baseline-dir=" + absent, "--report=" + tempDir.resolve("out/absent-baseline.json"));
        assertEquals(3, absentResult.rc(), absentResult.err());
        String absentJson = Files.readString(tempDir.resolve("out/absent-baseline.json"), StandardCharsets.UTF_8);
        assertTrue(absentJson.contains("\"status\": \"UNCOVERED\""));
        assertTrue(absentJson.contains("\"domain_forbidden_dependency\""));
        assertTrue(absentJson.contains("\"package_cycle\""));
        assertFalse(Files.exists(absent));
    }

    @Test
    void baselineFreezeIsReadOnlyAndNewViolationIsReported() throws Exception {
        Path domainDir = tempDir.resolve("rev2-domain");
        Path serviceInfraDir = tempDir.resolve("rev2-service-infra");
        String classes = compileReverseTwoModules(domainDir, serviceInfraDir);
        Path config = writeConfig(CONFIG);
        Path baseline = tempDir.resolve("baseline-full");
        writeBaselineFull(baseline);
        Map<String, String> baselineBefore = snapshotTree(baseline);

        Result pass = runCli("--classes=" + classes, "--config=" + config,
                "--baseline-dir=" + baseline, "--report=" + tempDir.resolve("out/base-pass.json"));
        assertEquals(0, pass.rc(), pass.err());
        assertTrue(Files.readString(tempDir.resolve("out/base-pass.json"), StandardCharsets.UTF_8)
                .contains("\"status\": \"PASS\""));
        assertEquals(baselineBefore, snapshotTree(baseline));

        Path newDir = tempDir.resolve("rev2-new-domain");
        Map<String, String> newSources = new LinkedHashMap<>();
        newSources.put("com/example/app/domain/AnotherBadOrder.java",
                "package com.example.app.domain;\nimport com.example.app.service.OrderService;\n"
                        + "public class AnotherBadOrder { public void invoke(OrderService s) { s.handle(new Order()); } }\n");
        compile(newDir, domainDir + File.pathSeparator + serviceInfraDir, newSources);
        String allClasses = classes + "," + newDir;
        Result violation = runCli("--classes=" + allClasses, "--config=" + config,
                "--baseline-dir=" + baseline, "--report=" + tempDir.resolve("out/base-new.json"));
        assertEquals(1, violation.rc(), violation.err());
        String json = Files.readString(tempDir.resolve("out/base-new.json"), StandardCharsets.UTF_8);
        assertTrue(json.contains("\"status\": \"VIOLATION\""));
        assertTrue(json.contains("unfrozen_violations_detected"));
        assertTrue(json.contains("com.example.app.domain.AnotherBadOrder -> com.example.app.service.OrderService"));
        assertFalse(json.contains("com.example.app.domain.BadOrder -> com.example.app.service.OrderService"));
        assertEquals(baselineBefore, snapshotTree(baseline));
    }

    @Test
    void baselineSymlinkShardAndNonRegularShardAreRejected() throws Exception {
        String classes = compileReverse(tempDir.resolve("symlink-baseline-classes"));
        Path config = writeConfig(CONFIG);
        Path baseline = Files.createDirectories(tempDir.resolve("baseline-symlink"));
        Files.writeString(baseline.resolve("domain_forbidden_dependency.txt"), "", StandardCharsets.UTF_8);
        Path external = tempDir.resolve("outside-shard.txt");
        Files.writeString(external, "package cycle: com.example.app.domain, com.example.app.service\n",
                StandardCharsets.UTF_8);
        String externalBefore = sha256Hex(external);
        Path shardLink = baseline.resolve("package_cycle.txt");
        Files.createSymbolicLink(shardLink, external);
        Map<String, String> before = snapshotTree(baseline);

        Result result = runCli("--classes=" + classes, "--config=" + config,
                "--baseline-dir=" + baseline, "--report=" + tempDir.resolve("out/symlink-shard.json"));
        assertEquals(2, result.rc(), result.err());
        String json = Files.readString(tempDir.resolve("out/symlink-shard.json"), StandardCharsets.UTF_8);
        assertTrue(json.contains("\"status\": \"ERROR\""));
        assertTrue(json.contains("baseline_shard_unreadable"));
        assertTrue(result.err().contains("baseline_shard_unreadable"), result.err());
        assertTrue(Files.isSymbolicLink(shardLink));
        assertEquals(externalBefore, sha256Hex(external));
        assertEquals(before, snapshotTree(baseline));

        Path baselineDirShard = Files.createDirectories(tempDir.resolve("baseline-dir-shard"));
        Files.writeString(baselineDirShard.resolve("domain_forbidden_dependency.txt"), "", StandardCharsets.UTF_8);
        Files.createDirectories(baselineDirShard.resolve("package_cycle.txt"));
        Result dirResult = runCli("--classes=" + classes, "--config=" + config,
                "--baseline-dir=" + baselineDirShard, "--report=" + tempDir.resolve("out/dir-shard.json"));
        assertEquals(2, dirResult.rc(), dirResult.err());
        assertTrue(dirResult.err().contains("baseline_shard_unreadable"), dirResult.err());
    }

    @Test
    void reportSymlinkTargetAndSymlinkParentAreRejected() throws Exception {
        String classes = compileReverse(tempDir.resolve("report-sec-classes"));
        Path config = writeConfig(CONFIG);
        Path victim = tempDir.resolve("victim.txt");
        Files.writeString(victim, "VICTIM-KEEP", StandardCharsets.UTF_8);
        Path outDir = Files.createDirectories(tempDir.resolve("report-out"));
        Path reportLink = outDir.resolve("report.json");
        Files.createSymbolicLink(reportLink, victim);

        Result targetResult = runCli("--classes=" + classes, "--config=" + config,
                "--report=" + reportLink);
        assertEquals(2, targetResult.rc(), targetResult.err());
        assertTrue(targetResult.err().contains("report_target_symlink"), targetResult.err());
        assertTrue(Files.isSymbolicLink(reportLink));
        assertEquals("VICTIM-KEEP", Files.readString(victim, StandardCharsets.UTF_8));

        Path realParent = Files.createDirectories(tempDir.resolve("report-real-parent"));
        Path linkParent = tempDir.resolve("report-link-parent");
        Files.createSymbolicLink(linkParent, realParent);
        Result parentResult = runCli("--classes=" + classes, "--config=" + config,
                "--report=" + linkParent.resolve("report.json"));
        assertEquals(2, parentResult.rc(), parentResult.err());
        assertTrue(parentResult.err().contains("report_parent_symlink"), parentResult.err());
        assertFalse(Files.exists(realParent.resolve("report.json")));
    }

    @Test
    void reportInsideBaselineDirIsRejectedWithoutWrites() throws Exception {
        String classes = compileReverse(tempDir.resolve("guard-classes"));
        Path config = writeConfig(CONFIG);
        Path baseline = Files.createDirectories(tempDir.resolve("guard-baseline"));
        Files.writeString(baseline.resolve("domain_forbidden_dependency.txt"), "", StandardCharsets.UTF_8);
        Files.writeString(baseline.resolve("package_cycle.txt"), "", StandardCharsets.UTF_8);
        Map<String, String> before = snapshotTree(baseline);
        Path reportInside = baseline.resolve("report.json");
        Result result = runCli("--classes=" + classes, "--config=" + config,
                "--baseline-dir=" + baseline, "--report=" + reportInside);
        assertEquals(2, result.rc(), result.err());
        assertTrue(result.err().contains("report_inside_baseline_dir"), result.err());
        assertFalse(Files.exists(reportInside));
        assertEquals(before, snapshotTree(baseline));
    }

    @Test
    void invalidConfigsAreRejected() throws Exception {
        String classes = compileReverse(tempDir.resolve("config-classes"));
        Path unknownField = writeConfig("{\"base_package\":\"com.example.app\",\"unknown\":true}");
        Result unknown = runCli("--classes=" + classes, "--config=" + unknownField,
                "--report=" + tempDir.resolve("out/cfg-unknown.json"));
        assertEquals(2, unknown.rc(), unknown.err());
        assertTrue(unknown.err().contains("invalid_config"), unknown.err());

        Path duplicateKey = writeConfig("{\"base_package\":\"com.example.app\",\"base_package\":\"com.example.app\"}");
        Result duplicate = runCli("--classes=" + classes, "--config=" + duplicateKey,
                "--report=" + tempDir.resolve("out/cfg-dup.json"));
        assertEquals(2, duplicate.rc(), duplicate.err());
        assertTrue(duplicate.err().contains("invalid_config"), duplicate.err());

        Path loneSurrogate = writeConfig("{\"base_package\":\"\\uD800\"}");
        Result surrogate = runCli("--classes=" + classes, "--config=" + loneSurrogate,
                "--report=" + tempDir.resolve("out/cfg-surrogate.json"));
        assertEquals(2, surrogate.rc(), surrogate.err());
        assertTrue(surrogate.err().contains("invalid_config"), surrogate.err());
    }

    @Test
    void reportWriteAtomicRejectsSymlinkTargets() throws Exception {
        Report report = new Report();
        report.status = "PASS";
        report.reason = "all_rules_passed";
        Path out = Files.createDirectories(tempDir.resolve("atomic-out"));
        Path victim = tempDir.resolve("atomic-victim.txt");
        Files.writeString(victim, "KEEP", StandardCharsets.UTF_8);
        Path link = out.resolve("report.json");
        Files.createSymbolicLink(link, victim);
        assertEquals("report_target_symlink", Report.writeAtomic(link, report));
        assertTrue(Files.isSymbolicLink(link));
        assertEquals("KEEP", Files.readString(victim, StandardCharsets.UTF_8));

        Path realParent = Files.createDirectories(tempDir.resolve("atomic-real"));
        Path linkParent = tempDir.resolve("atomic-link");
        Files.createSymbolicLink(linkParent, realParent);
        assertEquals("report_parent_symlink", Report.writeAtomic(linkParent.resolve("r.json"), report));
        assertFalse(Files.exists(realParent.resolve("r.json")));
    }

    @Test
    void activeRuleZeroScopeCoverageMatrix() throws Exception {
        // 1. All active rules miss (imported classes are outside base_package & domain_packages) -> UNCOVERED (executed_count kept).
        Path otherClasses = tempDir.resolve("scope-other-classes");
        Map<String, String> otherSrc = new LinkedHashMap<>();
        otherSrc.put("org/other/Foo.java", "package org.other;\npublic class Foo {}\n");
        compile(otherClasses, null, otherSrc);
        Path defaultCfg = writeConfig(CONFIG);
        Path rep1 = tempDir.resolve("out/scope-all-zero.json");
        Result r1 = runCli("--classes=" + otherClasses, "--config=" + defaultCfg, "--report=" + rep1);
        assertEquals(3, r1.rc(), r1.err());
        String j1 = Files.readString(rep1, StandardCharsets.UTF_8);
        assertTrue(j1.contains("\"status\": \"UNCOVERED\""), j1);
        assertTrue(j1.contains("\"executed_count\": 1"), j1);
        assertTrue(j1.contains("\"reason\": \"no_classes_in_rule_scope\""), j1);
        assertTrue(j1.contains("\"schema_version\": 2"), j1);
        assertTrue(j1.contains("\"domain_forbidden_dependency\": 0"), j1);

        // 2. Cycle rule covered, domain rule misses -> UNCOVERED (scheme A).
        Path noDomainClasses = tempDir.resolve("scope-nodomain-classes");
        Map<String, String> noDomainSrc = new LinkedHashMap<>();
        noDomainSrc.put("com/example/app/service/AppSvc.java",
                "package com.example.app.service;\npublic class AppSvc {}\n");
        compile(noDomainClasses, null, noDomainSrc);
        Path rep2 = tempDir.resolve("out/scope-nodomain.json");
        Result r2 = runCli("--classes=" + noDomainClasses, "--config=" + defaultCfg, "--report=" + rep2);
        assertEquals(3, r2.rc(), r2.err());
        String j2 = Files.readString(rep2, StandardCharsets.UTF_8);
        assertTrue(j2.contains("\"reason\": \"no_classes_in_rule_scope\""), j2);

        // 3. Cycle-only active & covered -> PASS.
        Path cycleOnlyCfg = writeConfig("""
                {
                  "schema_version": 1,
                  "base_package": "com.example.app",
                  "domain_packages": [],
                  "check_cycles": true
                }
                """);
        Path rep3 = tempDir.resolve("out/scope-cycle-only.json");
        Result r3 = runCli("--classes=" + noDomainClasses, "--config=" + cycleOnlyCfg, "--report=" + rep3);
        assertEquals(0, r3.rc(), r3.err());
        assertTrue(Files.readString(rep3, StandardCharsets.UTF_8).contains("\"status\": \"PASS\""));

        // 4. Domain covered (outside base_package), cycle rule active & misses -> UNCOVERED.
        Path splitDomainClasses = tempDir.resolve("scope-split-classes");
        Map<String, String> splitSrc = new LinkedHashMap<>();
        splitSrc.put("org/model/Item.java", "package org.model;\npublic class Item {}\n");
        compile(splitDomainClasses, null, splitSrc);
        Path splitCfg = writeConfig("""
                {
                  "schema_version": 1,
                  "base_package": "com.example.app",
                  "domain_packages": ["org.model"],
                  "forbidden_domain_imports": ["org.infra"],
                  "check_cycles": true
                }
                """);
        Path rep4 = tempDir.resolve("out/scope-split-both.json");
        Result r4 = runCli("--classes=" + splitDomainClasses, "--config=" + splitCfg, "--report=" + rep4);
        assertEquals(3, r4.rc(), r4.err());
        assertTrue(Files.readString(rep4, StandardCharsets.UTF_8).contains("\"reason\": \"no_classes_in_rule_scope\""));

        // 5. Domain-only active & covered (zero dependencies still counts as matched) -> PASS.
        Path domainOnlyCfg = writeConfig("""
                {
                  "schema_version": 1,
                  "base_package": "com.example.app",
                  "domain_packages": ["org.model"],
                  "forbidden_domain_imports": ["org.infra"],
                  "check_cycles": false
                }
                """);
        Path rep5 = tempDir.resolve("out/scope-domain-only.json");
        Result r5 = runCli("--classes=" + splitDomainClasses, "--config=" + domainOnlyCfg, "--report=" + rep5);
        assertEquals(0, r5.rc(), r5.err());
        assertTrue(Files.readString(rep5, StandardCharsets.UTF_8).contains("\"status\": \"PASS\""));

        // 6. Real violation takes precedence over missing cycle scope -> VIOLATION.
        Path splitViolClasses = tempDir.resolve("scope-split-viol-classes");
        Map<String, String> splitViolSrc = new LinkedHashMap<>();
        splitViolSrc.put("org/infra/Helper.java", "package org.infra;\npublic class Helper {}\n");
        splitViolSrc.put("org/model/BadItem.java",
                "package org.model;\nimport org.infra.Helper;\npublic class BadItem { Helper h; }\n");
        compile(splitViolClasses, null, splitViolSrc);
        Path rep6 = tempDir.resolve("out/scope-viol-priority.json");
        Result r6 = runCli("--classes=" + splitViolClasses, "--config=" + splitCfg, "--report=" + rep6);
        assertEquals(1, r6.rc(), r6.err());
        assertTrue(Files.readString(rep6, StandardCharsets.UTF_8).contains("\"status\": \"VIOLATION\""));

        // 7. Frozen violation (would otherwise PASS) + missing cycle scope -> UNCOVERED.
        Path baseline = Files.createDirectories(tempDir.resolve("scope-baseline"));
        Files.writeString(baseline.resolve("domain_forbidden_dependency.txt"),
                "org.model.BadItem -> org.infra.Helper\n", StandardCharsets.UTF_8);
        Files.writeString(baseline.resolve("package_cycle.txt"), "", StandardCharsets.UTF_8);
        Path rep7 = tempDir.resolve("out/scope-frozen-uncovered.json");
        Result r7 = runCli("--classes=" + splitViolClasses, "--config=" + splitCfg,
                "--baseline-dir=" + baseline, "--report=" + rep7);
        assertEquals(3, r7.rc(), r7.err());
        assertTrue(Files.readString(rep7, StandardCharsets.UTF_8).contains("\"reason\": \"no_classes_in_rule_scope\""));
    }

    @Test
    void cycleAcrossBoundRootsIsCovered() throws Exception {
        Path classes = tempDir.resolve("bound-roots");
        Map<String, String> sources = new LinkedHashMap<>();
        sources.put("org/demo/a/A.java", "package org.demo.a; public class A { net.sample.b.B b; }");
        sources.put("net/sample/b/B.java", "package net.sample.b; public class B { org.demo.a.A a; }");
        compile(classes, null, sources);
        Path config = writeConfig("""
            {"schema_version":2,"base_packages":["org.demo","net.sample"],
             "domain_packages":[],"check_cycles":true}
            """);
        Path report = tempDir.resolve("out/bound-roots.json");
        Result result = runCli("--classes=" + classes, "--config=" + config, "--report=" + report);
        assertEquals(1, result.rc(), result.err());
        String text = Files.readString(report, StandardCharsets.UTF_8);
        assertTrue(text.contains("\"package_cycle\": 2"), text);
        assertTrue(text.contains("package_cycle"), text);
    }
}
