package io.xzhi.archunit;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Deterministic JSON report for archunit-runner. */
final class Report {
    static final int SCHEMA_VERSION = 2;
    static final String TOOL = "archunit-runner";

    static final class Violation implements Comparable<Violation> {
        final String ruleId;
        final String message;

        Violation(String ruleId, String message) {
            this.ruleId = ruleId;
            this.message = message;
        }

        @Override
        public int compareTo(Violation other) {
            int c = ruleId.compareTo(other.ruleId);
            if (c != 0) {
                return c;
            }
            return message.compareTo(other.message);
        }

        @Override
        public boolean equals(Object obj) {
            if (!(obj instanceof Violation other)) {
                return false;
            }
            return ruleId.equals(other.ruleId) && message.equals(other.message);
        }

        @Override
        public int hashCode() {
            return ruleId.hashCode() * 31 + message.hashCode();
        }
    }

    String status = "ERROR";
    int executedCount = 0;
    final TreeMap<String, Integer> ruleCoverage = new TreeMap<>();
    final TreeSet<Violation> violations = new TreeSet<>();
    final TreeSet<String> missingShards = new TreeSet<>();
    String reason = "internal_error";

    String toJson() {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\n");
        sb.append("  \"schema_version\": ").append(SCHEMA_VERSION).append(",\n");
        sb.append("  \"tool\": ").append(jsonString(TOOL)).append(",\n");
        sb.append("  \"status\": ").append(jsonString(status)).append(",\n");
        sb.append("  \"executed_count\": ").append(executedCount).append(",\n");
        sb.append("  \"rule_coverage\": {");
        int coverageIndex = 0;
        for (var entry : ruleCoverage.entrySet()) {
            if (coverageIndex++ > 0) { sb.append(","); }
            sb.append("\n    ").append(jsonString(entry.getKey())).append(": ").append(entry.getValue());
        }
        if (!ruleCoverage.isEmpty()) { sb.append("\n  "); }
        sb.append("},\n");
        sb.append("  \"violations\": ");
        if (violations.isEmpty()) {
            sb.append("[]");
        } else {
            sb.append("[\n");
            int i = 0;
            for (Violation v : violations) {
                sb.append("    {\n");
                sb.append("      \"rule_id\": ").append(jsonString(v.ruleId)).append(",\n");
                sb.append("      \"message\": ").append(jsonString(v.message)).append("\n");
                sb.append("    }");
                if (++i < violations.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ]");
        }
        sb.append(",\n");
        sb.append("  \"missing_shards\": ");
        appendStringArray(sb, missingShards);
        sb.append(",\n");
        sb.append("  \"reason\": ").append(jsonString(reason)).append("\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static void appendStringArray(StringBuilder sb, Set<String> values) {
        if (values.isEmpty()) {
            sb.append("[]");
            return;
        }
        sb.append("[\n");
        int i = 0;
        for (String value : values) {
            sb.append("    ").append(jsonString(value));
            if (++i < values.size()) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("  ]");
    }

    static String jsonString(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(value.length() + 2);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x7f) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    /**
     * Validates that the report target is safe to write (P1-1):
     * refuses symlink targets, non-regular existing targets, symlinked parent directories,
     * and non-directory parents, all checked without following links.
     */
    static String validateTargetPath(Path reportPath) {
        Path target = reportPath.toAbsolutePath().normalize();
        Path parent = target.getParent();
        if (parent == null) {
            return "report_write_failed";
        }
        try {
            if (Files.isSymbolicLink(target)) {
                return "report_target_symlink";
            }
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                BasicFileAttributes attrs = Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attrs.isSymbolicLink()) {
                    return "report_target_symlink";
                }
                if (!attrs.isRegularFile()) {
                    return "report_target_not_regular";
                }
            }
            return validateParentPath(parent);
        } catch (IOException | SecurityException e) {
            return "report_write_failed";
        }
    }

    /**
     * Per-segment NOFOLLOW_LINKS validation of every existing parent directory component.
     * Symlinks are rejected, except platform-level root aliases (direct children of the
     * filesystem root such as /tmp -> private/tmp or /var -> private/var on macOS).
     */
    private static String validateParentPath(Path parent) {
        Path root = parent.getRoot();
        if (root == null) {
            return "report_write_failed";
        }
        Path current = root;
        int total = parent.getNameCount();
        int index = 0;
        try {
            for (Path segment : parent) {
                current = current.resolve(segment.toString());
                index++;
                boolean last = index == total;
                if (Files.isSymbolicLink(current)) {
                    if (!isRootLevelAlias(current)) {
                        return "report_parent_symlink";
                    }
                    if (!Files.isDirectory(current.toRealPath())) {
                        return "report_parent_not_directory";
                    }
                    continue;
                }
                if (Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                    BasicFileAttributes attrs = Files.readAttributes(
                            current, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (attrs.isSymbolicLink()) {
                        return "report_parent_symlink";
                    }
                    if (!attrs.isDirectory()) {
                        return "report_parent_not_directory";
                    }
                }
                if (!last && !Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                    break;
                }
            }
            return null;
        } catch (IOException | SecurityException e) {
            return "report_write_failed";
        }
    }

    private static boolean isRootLevelAlias(Path path) {
        Path root = path.getRoot();
        Path parent = path.getParent();
        return root != null && parent != null && parent.equals(root);
    }

    /** Writes the report atomically; returns {@code null} on success or a stable error reason code. */
    static String writeAtomic(Path reportPath, Report report) {
        Path target = reportPath.toAbsolutePath().normalize();
        Path parent = target.getParent();
        if (parent == null) {
            return "report_write_failed";
        }
        String issue = validateTargetPath(target);
        if (issue != null) {
            return issue;
        }
        try {
            Files.createDirectories(parent);
            issue = validateTargetPath(target);
            if (issue != null) {
                return issue;
            }
            Path tmp = Files.createTempFile(parent, ".archunit-report.", ".tmp");
            boolean moved = false;
            try {
                Files.writeString(tmp, report.toJson(), StandardCharsets.UTF_8);
                issue = validateTargetPath(target);
                if (issue != null) {
                    return issue;
                }
                try {
                    Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                }
                moved = true;
                return null;
            } finally {
                if (!moved) {
                    try {
                        Files.deleteIfExists(tmp);
                    } catch (IOException ignored) {
                        // best effort cleanup
                    }
                }
            }
        } catch (IOException | SecurityException e) {
            return "report_write_failed";
        }
    }
}
