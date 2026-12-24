package io.xzhi.archunit;

import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/** CLI implementation for archunit-runner. */
final class Cli {
    private static final int MAX_CONFIG_BYTES = 1024 * 1024;
    private static final int MAX_BASELINE_SHARD_BYTES = 16 * 1024 * 1024;

    private static final class Args {
        String classes;
        String config;
        String baselineDir;
        String report;
    }

    int run(String[] argv, PrintStream out, PrintStream err) {
        Report report = new Report();
        Args args = new Args();
        Path reportPath = null;
        Path baselineDir = null;
        String parseError = parseArgs(argv, args);
        if (args.report != null && !args.report.isEmpty()) {
            try {
                reportPath = Paths.get(args.report).toAbsolutePath().normalize();
            } catch (Exception ignored) {
                reportPath = null;
            }
        }
        if (args.baselineDir != null && !args.baselineDir.isEmpty()) {
            try {
                baselineDir = Paths.get(args.baselineDir).toAbsolutePath().normalize();
            } catch (Exception ignored) {
                baselineDir = null;
            }
        }
        boolean reportBlocked = baselineDir != null && reportPath != null && isInside(reportPath, baselineDir);
        if (reportBlocked) {
            reportPath = null;
        }
        if (parseError != null) {
            return fail(report, parseError, reportPath, out, err);
        }
        if (args.report == null || args.report.isEmpty()) {
            return fail(report, "missing_report", null, out, err);
        }
        if (reportPath == null) {
            return fail(report, reportBlocked ? "report_inside_baseline_dir" : "invalid_report_path", null, out, err);
        }
        if (args.baselineDir != null && args.baselineDir.isEmpty()) {
            return fail(report, "invalid_arguments", reportPath, out, err);
        }
        if (args.classes == null || args.classes.isEmpty()) {
            return fail(report, "missing_classes", reportPath, out, err);
        }
        if (args.config == null || args.config.isEmpty()) {
            return fail(report, "missing_config", reportPath, out, err);
        }
        // P1-1: never write a report through a symlink target or symlinked parent directory.
        String reportIssue = Report.validateTargetPath(reportPath);
        if (reportIssue != null) {
            return fail(report, reportIssue, null, out, err);
        }

        ArchConfig config;
        try {
            Path configPath = Paths.get(args.config).toAbsolutePath().normalize();
            BasicFileAttributes attrs = Files.readAttributes(configPath, BasicFileAttributes.class);
            if (!attrs.isRegularFile() || attrs.size() > MAX_CONFIG_BYTES || !Files.isReadable(configPath)) {
                return fail(report, "config_unreadable", reportPath, out, err);
            }
            String json = decodeUtf8(Files.readAllBytes(configPath));
            config = ArchConfig.parse(json);
        } catch (ArchConfig.ConfigException e) {
            return fail(report, "invalid_config", reportPath, out, err);
        } catch (Exception e) {
            return fail(report, "config_unreadable", reportPath, out, err);
        }

        TreeSet<String> activeRules = new TreeSet<>(config.activeRuleIds());

        // Strictly read-only baseline shard loading (R05): no create, no write, no FreezingArchRule store.
        Map<String, Set<String>> baseline = null;
        if (baselineDir != null) {
            baseline = new TreeMap<>();
            boolean baseExists = Files.exists(baselineDir);
            if (baseExists && !Files.isDirectory(baselineDir)) {
                return fail(report, "baseline_dir_invalid", reportPath, out, err);
            }
            for (String ruleId : activeRules) {
                if (!baseExists) {
                    report.missingShards.add(ruleId);
                    continue;
                }
                Path shard = baselineDir.resolve(ruleId + ".txt");
                BasicFileAttributes attrs;
                try {
                    // P1-1: NOFOLLOW_LINKS rejects symlink shards (including dangling ones) and non-regular files.
                    if (Files.isSymbolicLink(shard)) {
                        return fail(report, "baseline_shard_unreadable", reportPath, out, err);
                    }
                    attrs = Files.readAttributes(shard, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                } catch (NoSuchFileException e) {
                    report.missingShards.add(ruleId);
                    continue;
                } catch (AccessDeniedException e) {
                    return fail(report, "baseline_shard_unreadable", reportPath, out, err);
                } catch (IOException | SecurityException e) {
                    if (!Files.exists(shard, LinkOption.NOFOLLOW_LINKS)) {
                        report.missingShards.add(ruleId);
                        continue;
                    }
                    return fail(report, "baseline_shard_unreadable", reportPath, out, err);
                }
                if (attrs.isSymbolicLink() || !attrs.isRegularFile()
                        || attrs.size() > MAX_BASELINE_SHARD_BYTES || !Files.isReadable(shard)) {
                    return fail(report, "baseline_shard_unreadable", reportPath, out, err);
                }
                Set<String> lines = new TreeSet<>();
                try {
                    if (Files.isSymbolicLink(shard)) {
                        return fail(report, "baseline_shard_unreadable", reportPath, out, err);
                    }
                    String content = decodeUtf8(Files.readAllBytes(shard));
                    for (String line : content.split("\n", -1)) {
                        String value = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
                        value = value.trim();
                        if (value.isEmpty() || value.startsWith("#")) {
                            continue;
                        }
                        lines.add(value);
                    }
                } catch (Exception e) {
                    return fail(report, "baseline_shard_unreadable", reportPath, out, err);
                }
                baseline.put(ruleId, lines);
            }
        }

        List<Path> classDirs = new ArrayList<>();
        String[] parts = args.classes.split(",", -1);
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                return fail(report, "invalid_arguments", reportPath, out, err);
            }
            try {
                classDirs.add(Paths.get(trimmed).toAbsolutePath().normalize());
            } catch (Exception e) {
                return fail(report, "invalid_arguments", reportPath, out, err);
            }
        }
        boolean anyMissingDir = false;
        boolean anyEmptyDir = false;
        List<Path> importable = new ArrayList<>();
        for (Path dir : classDirs) {
            if (!Files.exists(dir) || !Files.isDirectory(dir)) {
                anyMissingDir = true;
                continue;
            }
            if (!containsClassFile(dir)) {
                anyEmptyDir = true;
                continue;
            }
            importable.add(dir);
        }

        JavaClasses classes = null;
        int executed = 0;
        if (!importable.isEmpty()) {
            try {
                classes = new ClassFileImporter().importPaths(importable);
                executed = classes.size();
            } catch (Exception | LinkageError e) {
                return fail(report, "class_import_failed", reportPath, out, err);
            }
        }
        report.executedCount = executed;

        if (anyMissingDir) {
            report.status = "UNCOVERED";
            report.reason = "classes_dir_missing";
            return emit(report, reportPath, out, err);
        }
        if (anyEmptyDir) {
            report.status = "UNCOVERED";
            report.reason = "classes_dir_empty";
            return emit(report, reportPath, out, err);
        }
        if (executed == 0) {
            report.status = "UNCOVERED";
            report.reason = "no_classes_imported";
            return emit(report, reportPath, out, err);
        }
        if (baselineDir != null && !report.missingShards.isEmpty()) {
            report.status = "UNCOVERED";
            report.reason = "missing_baseline_shards";
            return emit(report, reportPath, out, err);
        }

        TreeSet<Report.Violation> current = new TreeSet<>();
        boolean missingRuleScope = false;
        if (activeRules.contains(ArchConfig.RULE_DOMAIN_FORBIDDEN)) {
            int matched = evaluateDomainRule(config, classes, current);
            report.ruleCoverage.put(ArchConfig.RULE_DOMAIN_FORBIDDEN, matched);
            if (matched == 0) {
                missingRuleScope = true;
            }
        }
        if (activeRules.contains(ArchConfig.RULE_PACKAGE_CYCLE)) {
            int matched = evaluateCycleRule(config, classes, current);
            report.ruleCoverage.put(ArchConfig.RULE_PACKAGE_CYCLE, matched);
            if (matched == 0) {
                missingRuleScope = true;
            }
        }

        List<Report.Violation> unfrozen = new ArrayList<>();
        for (Report.Violation v : current) {
            if (baseline != null) {
                Set<String> frozen = baseline.get(v.ruleId);
                if (frozen != null && frozen.contains(v.message)) {
                    continue;
                }
            }
            unfrozen.add(v);
        }
        report.violations.addAll(unfrozen);
        if (!unfrozen.isEmpty()) {
            report.status = "VIOLATION";
            report.reason = baseline != null ? "unfrozen_violations_detected" : "violations_detected";
        } else if (missingRuleScope) {
            report.status = "UNCOVERED";
            report.reason = "no_classes_in_rule_scope";
        } else {
            report.status = "PASS";
            report.reason = "all_rules_passed";
        }
        return emit(report, reportPath, out, err);
    }

    private static String parseArgs(String[] argv, Args args) {
        String error = null;
        Map<String, Boolean> seen = new LinkedHashMap<>();
        for (int i = 0; i < argv.length; i++) {
            String arg = argv[i];
            if (arg == null || !arg.startsWith("--") || arg.length() == 2) {
                if (error == null) {
                    error = "invalid_arguments";
                }
                continue;
            }
            String key;
            String value;
            int eq = arg.indexOf('=');
            if (eq >= 0) {
                key = arg.substring(0, eq);
                value = arg.substring(eq + 1);
            } else {
                key = arg;
                value = null;
            }
            boolean isOption = switch (key) {
                case "--classes", "--config", "--baseline-dir", "--report" -> true;
                default -> false;
            };
            if (!isOption) {
                if (error == null) {
                    error = "invalid_arguments";
                }
                continue;
            }
            if (value == null) {
                if (i + 1 >= argv.length) {
                    if (error == null) {
                        error = "invalid_arguments";
                    }
                    continue;
                }
                value = argv[++i];
            }
            if (seen.put(key, Boolean.TRUE) != null) {
                if (error == null) {
                    error = "invalid_arguments";
                }
                continue;
            }
            switch (key) {
                case "--classes" -> args.classes = value;
                case "--config" -> args.config = value;
                case "--baseline-dir" -> args.baselineDir = value;
                case "--report" -> args.report = value;
                default -> {
                    // unreachable
                }
            }
        }
        return error;
    }

    private static int fail(Report report, String reason, Path reportPath, PrintStream out, PrintStream err) {
        report.status = "ERROR";
        report.reason = reason;
        err.println("archunit-runner: " + reason);
        return emit(report, reportPath, out, err);
    }

    private static int emit(Report report, Path reportPath, PrintStream out, PrintStream err) {
        if (reportPath != null) {
            String failure = Report.writeAtomic(reportPath, report);
            if (failure != null) {
                err.println("archunit-runner: " + failure);
                out.println("archunit-runner status=ERROR executed=" + report.executedCount
                        + " violations=" + report.violations.size()
                        + " missing_shards=" + report.missingShards.size());
                return 2;
            }
        }
        out.println("archunit-runner status=" + report.status
                + " executed=" + report.executedCount
                + " violations=" + report.violations.size()
                + " missing_shards=" + report.missingShards.size());
        return switch (report.status) {
            case "PASS" -> 0;
            case "VIOLATION" -> 1;
            case "UNCOVERED" -> 3;
            default -> 2;
        };
    }

    private static int evaluateDomainRule(ArchConfig config, JavaClasses classes,
            Set<Report.Violation> out) {
        int matched = 0;
        for (JavaClass cls : classes) {
            if (!inAnyPackage(cls.getPackageName(), config.domainPackages)) {
                continue;
            }
            matched++;
            for (Dependency dependency : cls.getDirectDependenciesFromSelf()) {
                JavaClass target = normalizeTarget(dependency.getTargetClass());
                if (target == null || target.getName().equals(cls.getName())) {
                    continue;
                }
                if (!inAnyPackage(target.getPackageName(), config.forbiddenDomainImports)) {
                    continue;
                }
                out.add(new Report.Violation(ArchConfig.RULE_DOMAIN_FORBIDDEN,
                        cls.getName() + " -> " + target.getName()));
            }
        }
        return matched;
    }

    private static int evaluateCycleRule(ArchConfig config, JavaClasses classes,
            Set<Report.Violation> out) {
        int matched = 0;
        Map<String, TreeSet<String>> graph = new TreeMap<>();
        Set<String> nodes = new TreeSet<>();
        for (JavaClass cls : classes) {
            String pkg = cls.getPackageName();
            if (inAnyPackage(pkg, config.basePackages)) {
                matched++;
                nodes.add(pkg);
                graph.computeIfAbsent(pkg, k -> new TreeSet<>());
            }
        }
        for (JavaClass cls : classes) {
            String origin = cls.getPackageName();
            if (!inAnyPackage(origin, config.basePackages)) {
                continue;
            }
            for (Dependency dependency : cls.getDirectDependenciesFromSelf()) {
                JavaClass target = normalizeTarget(dependency.getTargetClass());
                if (target == null) {
                    continue;
                }
                String targetPkg = target.getPackageName();
                if (!inAnyPackage(targetPkg, config.basePackages) || targetPkg.equals(origin)) {
                    continue;
                }
                nodes.add(targetPkg);
                graph.computeIfAbsent(targetPkg, k -> new TreeSet<>());
                graph.computeIfAbsent(origin, k -> new TreeSet<>()).add(targetPkg);
            }
        }

        // Iterative Kosaraju SCC (deterministic via sorted nodes/edges).
        List<String> finishOrder = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        for (String node : nodes) {
            if (!visited.contains(node)) {
                finishOrder(node, graph, visited, finishOrder);
            }
        }
        Map<String, TreeSet<String>> reverse = new TreeMap<>();
        for (String node : nodes) {
            reverse.put(node, new TreeSet<>());
        }
        for (Map.Entry<String, TreeSet<String>> entry : graph.entrySet()) {
            for (String target : entry.getValue()) {
                reverse.computeIfAbsent(target, k -> new TreeSet<>()).add(entry.getKey());
            }
        }
        Set<String> assigned = new HashSet<>();
        List<String> component = new ArrayList<>();
        TreeSet<String> messages = new TreeSet<>();
        for (int i = finishOrder.size() - 1; i >= 0; i--) {
            String start = finishOrder.get(i);
            if (assigned.contains(start)) {
                continue;
            }
            component.clear();
            Deque<String> stack = new ArrayDeque<>();
            stack.push(start);
            assigned.add(start);
            while (!stack.isEmpty()) {
                String node = stack.pop();
                component.add(node);
                TreeSet<String> incoming = reverse.get(node);
                if (incoming == null) {
                    continue;
                }
                for (String previous : incoming) {
                    if (assigned.add(previous)) {
                        stack.push(previous);
                    }
                }
            }
            if (component.size() > 1) {
                List<String> members = new ArrayList<>(component);
                Collections.sort(members);
                messages.add("package cycle: " + String.join(", ", members));
            }
        }
        for (String message : messages) {
            out.add(new Report.Violation(ArchConfig.RULE_PACKAGE_CYCLE, message));
        }
        return matched;
    }

    private static void finishOrder(String start, Map<String, TreeSet<String>> graph, Set<String> visited,
            List<String> order) {
        Deque<String> nodeStack = new ArrayDeque<>();
        Deque<Iterator<String>> iteratorStack = new ArrayDeque<>();
        visited.add(start);
        nodeStack.push(start);
        iteratorStack.push(graph.getOrDefault(start, EMPTY_SET).iterator());
        while (!nodeStack.isEmpty()) {
            Iterator<String> iterator = iteratorStack.peek();
            if (iterator.hasNext()) {
                String next = iterator.next();
                if (visited.add(next)) {
                    nodeStack.push(next);
                    iteratorStack.push(graph.getOrDefault(next, EMPTY_SET).iterator());
                }
            } else {
                iteratorStack.pop();
                order.add(nodeStack.pop());
            }
        }
    }

    private static final TreeSet<String> EMPTY_SET = new TreeSet<>();

    private static JavaClass normalizeTarget(JavaClass target) {
        if (target == null) {
            return null;
        }
        if (target.isArray()) {
            try {
                return target.getBaseComponentType();
            } catch (RuntimeException e) {
                return null;
            }
        }
        return target;
    }

    private static boolean inAnyPackage(String packageName, List<String> prefixes) {
        for (String prefix : prefixes) {
            if (packageName.equals(prefix) || packageName.startsWith(prefix + ".")) {
                return true;
            }
        }
        return false;
    }

    private static boolean inPackageScope(String packageName, String basePackage) {
        return packageName.equals(basePackage) || packageName.startsWith(basePackage + ".");
    }

    private static boolean containsClassFile(Path dir) {
        try (Stream<Path> stream = Files.walk(dir)) {
            return stream.anyMatch(p -> Files.isRegularFile(p)
                    && p.getFileName() != null
                    && p.getFileName().toString().endsWith(".class"));
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    private static boolean isInside(Path reportPath, Path baselineDir) {
        if (reportPath.startsWith(baselineDir)) {
            return true;
        }
        Path reportCanonical = canonicalish(reportPath);
        Path baselineCanonical = canonicalish(baselineDir);
        return reportCanonical.startsWith(baselineCanonical);
    }

    private static Path canonicalish(Path absolute) {
        Path current = absolute;
        Deque<Path> tail = new ArrayDeque<>();
        while (current != null && !Files.exists(current)) {
            Path name = current.getFileName();
            if (name != null) {
                tail.addFirst(name);
            }
            current = current.getParent();
        }
        if (current == null) {
            return absolute;
        }
        try {
            Path resolved = current.toRealPath();
            for (Path part : tail) {
                resolved = resolved.resolve(part.toString());
            }
            return resolved;
        } catch (IOException | SecurityException e) {
            return absolute;
        }
    }

    private static String decodeUtf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }
}
