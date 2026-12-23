package io.xzhi.spotless;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Set;
import java.util.TreeSet;

/** Deterministic JSON report for spotless-cli. */
final class Report {
    static final int SCHEMA_VERSION = 1;
    static final String TOOL = "spotless-cli";

    String status = "ERROR";
    int executedCount = 0;
    final Set<String> violationFiles = new TreeSet<>();
    final Set<String> errorFiles = new TreeSet<>();
    String reason = "internal_error";

    String toJson() {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\n");
        sb.append("  \"schema_version\": ").append(SCHEMA_VERSION).append(",\n");
        sb.append("  \"tool\": ").append(jsonString(TOOL)).append(",\n");
        sb.append("  \"status\": ").append(jsonString(status)).append(",\n");
        sb.append("  \"executed_count\": ").append(executedCount).append(",\n");
        sb.append("  \"violation_files\": ");
        appendArray(sb, violationFiles);
        sb.append(",\n");
        sb.append("  \"error_files\": ");
        appendArray(sb, errorFiles);
        sb.append(",\n");
        sb.append("  \"reason\": ").append(jsonString(reason)).append("\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static void appendArray(StringBuilder sb, Set<String> values) {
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
     * Validates that the report target is safe to write (P0-1):
     * refuses symlink targets, non-regular existing targets, symlinked parent directories,
     * and non-directory parents, all checked without following links.
     *
     * @return {@code null} when safe, otherwise a stable error reason code.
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
                    // Remaining components cannot exist either; nothing more to check.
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

    /**
     * Writes the report atomically after re-validating the target and parent on every run.
     *
     * @return {@code null} on success, otherwise a stable error reason code.
     */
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
            Path tmp = Files.createTempFile(parent, ".spotless-report.", ".tmp");
            boolean moved = false;
            try {
                Files.writeString(tmp, report.toJson(), StandardCharsets.UTF_8);
                // Re-check immediately before replacement to avoid replacing a symlink target.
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
