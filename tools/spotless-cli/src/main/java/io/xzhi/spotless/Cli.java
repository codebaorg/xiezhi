package io.xzhi.spotless;

import com.diffplug.spotless.FormatterProperties;
import com.diffplug.spotless.FormatterStep;
import com.diffplug.spotless.generic.EndWithNewlineStep;
import com.diffplug.spotless.generic.TrimTrailingWhitespaceStep;
import com.diffplug.spotless.java.ImportOrderStep;
import com.diffplug.spotless.java.RemoveUnusedImportsStep;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.TreeSet;

/** CLI implementation for spotless-cli. */
final class Cli {
    private static final int MAX_FILES_FROM_BYTES = 16 * 1024 * 1024;
    private static final int MAX_FORMATTER_XML_BYTES = 4 * 1024 * 1024;
    private static final long MAX_SOURCE_FILE_BYTES = 8L * 1024 * 1024;
    private static final int MAX_PATH_DISPLAY = 1024;

    private static final class Args {
        String mode = "check";
        String repoRoot;
        String formatterXml;
        String importOrder;
        boolean removeUnusedImports;
        String filesFrom;
        String report;
    }

    private static final class FileFailure extends Exception {
        private static final long serialVersionUID = 1L;
        final String code;
        final String display;

        FileFailure(String code, String display) {
            super(code);
            this.code = code;
            this.display = display;
        }
    }

    private static final class ResolvedFile {
        final Path path;
        final String relPosix;

        ResolvedFile(Path path, String relPosix) {
            this.path = path;
            this.relPosix = relPosix;
        }
    }

    private static final class Change {
        final Path path;
        final byte[] original;
        final byte[] formatted;

        Change(Path path, byte[] original, byte[] formatted) {
            this.path = path;
            this.original = original;
            this.formatted = formatted;
        }
    }

    int run(String[] argv, PrintStream out, PrintStream err) {
        Report report = new Report();
        Args args = new Args();
        Path reportPath = null;

        String parseError = parseArgs(argv, args);
        // Recover report path even when other arguments are malformed, but never normalize a path containing '..'.
        boolean reportHasDotDot = hasDotDotSegment(args.report);
        if (args.report != null && !args.report.isEmpty() && !reportHasDotDot) {
            try {
                reportPath = Paths.get(args.report).toAbsolutePath().normalize();
            } catch (Exception ignored) {
                reportPath = null;
            }
        }
        if (parseError != null) {
            if (reportPath != null && args.repoRoot != null && !args.repoRoot.isEmpty()) {
                Path rg = null;
                Path rr = null;
                try {
                    rg = Paths.get(args.repoRoot).toAbsolutePath().normalize();
                    if (Files.isDirectory(rg)) {
                        rr = rg.toRealPath();
                    }
                } catch (Exception ignored) {
                    rr = null;
                }
                if (rr != null && isInsideRepoRoot(reportPath, rg, rr)) {
                    reportPath = null;
                }
            }
            return fail(report, parseError, reportPath, out, err);
        }
        if (args.report == null || args.report.isEmpty()) {
            return fail(report, "missing_report", null, out, err);
        }
        if (reportHasDotDot) {
            return fail(report, "invalid_report_path", null, out, err);
        }
        if (reportPath == null) {
            return fail(report, "invalid_report_path", null, out, err);
        }
        if (args.repoRoot == null || args.repoRoot.isEmpty()) {
            return fail(report, "missing_repo_root", reportPath, out, err);
        }
        if (args.formatterXml == null || args.formatterXml.isEmpty()) {
            return fail(report, "missing_formatter_xml", reportPath, out, err);
        }
        if (args.filesFrom == null || args.filesFrom.isEmpty()) {
            return fail(report, "missing_files_from", reportPath, out, err);
        }
        if (!args.mode.equals("check") && !args.mode.equals("apply")) {
            return fail(report, "invalid_mode", reportPath, out, err);
        }
        if (args.importOrder != null && hasControlChars(args.importOrder)) {
            return fail(report, "invalid_import_order", reportPath, out, err);
        }

        Path repoRootGiven;
        Path repoRootReal;
        try {
            repoRootGiven = Paths.get(args.repoRoot).toAbsolutePath().normalize();
            if (!Files.isDirectory(repoRootGiven)) {
                return fail(report, "repo_root_invalid", reportPath, out, err);
            }
            repoRootReal = repoRootGiven.toRealPath();
            if (!Files.isDirectory(repoRootReal)) {
                return fail(report, "repo_root_invalid", reportPath, out, err);
            }
        } catch (Exception e) {
            return fail(report, "repo_root_invalid", reportPath, out, err);
        }

        // P0-1: --report must never be inside --repo-root (lexical, symlink-aware, and canonical parent checked).
        if (isInsideRepoRoot(reportPath, repoRootGiven, repoRootReal)) {
            return fail(report, "report_inside_repo_root", null, out, err);
        }
        String reportTargetIssue = Report.validateTargetPath(reportPath);
        if (reportTargetIssue != null) {
            return fail(report, reportTargetIssue, null, out, err);
        }

        Path formatterXml;
        Properties formatterProperties;
        try {
            formatterXml = Paths.get(args.formatterXml).toAbsolutePath().normalize();
            BasicFileAttributes attrs = Files.readAttributes(formatterXml, BasicFileAttributes.class);
            if (!attrs.isRegularFile() || attrs.size() > MAX_FORMATTER_XML_BYTES || !Files.isReadable(formatterXml)) {
                return fail(report, "formatter_xml_unreadable", reportPath, out, err);
            }
            formatterProperties = FormatterProperties.from(formatterXml.toFile()).getProperties();
            if (formatterProperties == null) {
                return fail(report, "formatter_xml_invalid", reportPath, out, err);
            }
        } catch (Exception e) {
            return fail(report, "formatter_xml_invalid", reportPath, out, err);
        }

        List<String> rawPaths = new ArrayList<>();
        String filesError = readFilesFrom(args.filesFrom, rawPaths);
        if (filesError != null) {
            return fail(report, filesError, reportPath, out, err);
        }
        if (rawPaths.isEmpty()) {
            return fail(report, "empty_file_list", reportPath, out, err);
        }

        TreeMap<String, ResolvedFile> inputs = new TreeMap<>();
        List<FileFailure> pathFailures = new ArrayList<>();
        for (String raw : rawPaths) {
            try {
                ResolvedFile resolved = resolveInput(raw, repoRootGiven, repoRootReal);
                inputs.putIfAbsent(resolved.relPosix, resolved);
            } catch (FileFailure f) {
                pathFailures.add(f);
            }
        }
        if (!pathFailures.isEmpty()) {
            TreeSet<String> codes = new TreeSet<>();
            for (FileFailure f : pathFailures) {
                codes.add(f.code);
                report.errorFiles.add(f.display);
            }
            report.status = "ERROR";
            report.executedCount = 0;
            report.reason = codes.size() == 1 ? codes.first() : "multiple_file_errors";
            err.println("spotless-cli: " + report.reason);
            return emit(report, reportPath, out, err);
        }

        List<FormatterStep> steps = new ArrayList<>();
        try {
            if (args.removeUnusedImports) {
                steps.add(RemoveUnusedImportsStep.create(new BundledProvisioner()));
            }
            if (args.importOrder != null) {
                String[] groups = args.importOrder.split(",", -1);
                steps.add(ImportOrderStep.forJava().createFrom(groups));
            }
            steps.add(new EclipseJdtStep(formatterProperties));
            steps.add(TrimTrailingWhitespaceStep.create());
            steps.add(EndWithNewlineStep.create());
        } catch (Exception | LinkageError e) {
            closeQuietly(steps);
            return fail(report, "formatter_init_failed", reportPath, out, err);
        }

        int executed = 0;
        TreeSet<String> errorCodes = new TreeSet<>();
        TreeMap<String, Change> changes = new TreeMap<>();
        try {
            for (Map.Entry<String, ResolvedFile> entry : inputs.entrySet()) {
                String rel = entry.getKey();
                ResolvedFile rf = entry.getValue();
                byte[] original;
                try {
                    BasicFileAttributes currentAttrs = Files.readAttributes(
                            rf.path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (currentAttrs.isSymbolicLink()) {
                        errorCodes.add("symlink_not_allowed");
                        report.errorFiles.add(rel);
                        continue;
                    }
                    if (!currentAttrs.isRegularFile()) {
                        errorCodes.add("not_regular_file");
                        report.errorFiles.add(rel);
                        continue;
                    }
                    if (currentAttrs.size() > MAX_SOURCE_FILE_BYTES) {
                        errorCodes.add("file_too_large");
                        report.errorFiles.add(rel);
                        continue;
                    }
                    original = readBounded(rf.path, MAX_SOURCE_FILE_BYTES);
                } catch (TooLargeException e) {
                    errorCodes.add("file_too_large");
                    report.errorFiles.add(rel);
                    continue;
                } catch (IOException | SecurityException e) {
                    errorCodes.add("file_unreadable");
                    report.errorFiles.add(rel);
                    continue;
                }
                String raw;
                try {
                    raw = decodeUtf8(original);
                } catch (CharacterCodingException e) {
                    errorCodes.add("invalid_utf8");
                    report.errorFiles.add(rel);
                    continue;
                }
                boolean hasBom = raw.startsWith("\uFEFF");
                String text = hasBom ? raw.substring(1) : raw;
                String lineEnding = detectLineEnding(text);
                String unix = text.replace("\r\n", "\n").replace('\r', '\n');
                String formatted;
                try {
                    formatted = unix;
                    for (FormatterStep step : steps) {
                        formatted = step.format(formatted, rf.path.toFile());
                        if (formatted == null) {
                            throw new IllegalStateException("null formatter result");
                        }
                    }
                } catch (Exception | LinkageError | StackOverflowError e) {
                    errorCodes.add("format_error");
                    report.errorFiles.add(rel);
                    continue;
                }
                formatted = formatted.replace("\n", lineEnding);
                if (hasBom) {
                    formatted = "\uFEFF" + formatted;
                }
                byte[] formattedBytes = formatted.getBytes(StandardCharsets.UTF_8);
                executed++;
                if (!Arrays.equals(original, formattedBytes)) {
                    changes.put(rel, new Change(rf.path, original, formattedBytes));
                }
            }
        } finally {
            closeQuietly(steps);
        }

        report.executedCount = executed;
        if (!report.errorFiles.isEmpty()) {
            report.status = "ERROR";
            report.violationFiles.addAll(changes.keySet());
            report.reason = errorCodes.size() == 1 ? errorCodes.first() : "multiple_file_errors";
            err.println("spotless-cli: " + report.reason);
            return emit(report, reportPath, out, err);
        }

        if (args.mode.equals("check")) {
            report.violationFiles.addAll(changes.keySet());
            if (changes.isEmpty()) {
                report.status = "PASS";
                report.reason = "all_files_formatted";
            } else {
                report.status = "VIOLATION";
                report.reason = "formatting_violations_detected";
            }
            return emit(report, reportPath, out, err);
        }

        // apply mode: re-check path safety (no symlink any component below repo root),
        // verify no target changed concurrently, then atomically replace.
        for (Map.Entry<String, Change> entry : changes.entrySet()) {
            Change change = entry.getValue();
            String rel = entry.getKey();
            Path relPath = repoRootReal.relativize(change.path);
            try {
                verifyNoSymlinkUnderRoot(repoRootReal, relPath, rel);
            } catch (FileFailure f) {
                errorCodes.add(f.code);
                report.errorFiles.add(rel);
                continue;
            }
            byte[] current;
            try {
                current = readBounded(change.path, MAX_SOURCE_FILE_BYTES);
            } catch (TooLargeException e) {
                errorCodes.add("file_too_large");
                report.errorFiles.add(rel);
                continue;
            } catch (IOException | SecurityException e) {
                errorCodes.add("file_unreadable");
                report.errorFiles.add(rel);
                continue;
            }
            if (!Arrays.equals(current, change.original)) {
                errorCodes.add("file_changed_during_apply");
                report.errorFiles.add(rel);
            }
        }
        if (!report.errorFiles.isEmpty()) {
            report.status = "ERROR";
            report.reason = errorCodes.size() == 1 ? errorCodes.first() : "multiple_file_errors";
            err.println("spotless-cli: " + report.reason);
            return emit(report, reportPath, out, err);
        }

        TreeSet<String> written = new TreeSet<>();
        for (Map.Entry<String, Change> entry : changes.entrySet()) {
            String rel = entry.getKey();
            Change change = entry.getValue();
            try {
                writeAtomic(change.path, change.formatted);
                written.add(rel);
            } catch (UnsafePathException e) {
                errorCodes.add(e.code);
                report.errorFiles.add(rel);
            } catch (Exception e) {
                errorCodes.add("write_error");
                report.errorFiles.add(rel);
            }
        }
        report.violationFiles.addAll(written);
        if (!report.errorFiles.isEmpty()) {
            report.status = "ERROR";
            report.reason = errorCodes.size() == 1 ? errorCodes.first() : "multiple_file_errors";
            err.println("spotless-cli: " + report.reason);
            return emit(report, reportPath, out, err);
        }
        report.status = "PASS";
        report.reason = "all_files_formatted";
        return emit(report, reportPath, out, err);
    }

    private static int fail(Report report, String reason, Path reportPath, PrintStream out, PrintStream err) {
        report.status = "ERROR";
        report.reason = reason;
        err.println("spotless-cli: " + reason);
        return emit(report, reportPath, out, err);
    }

    private static int emit(Report report, Path reportPath, PrintStream out, PrintStream err) {
        if (reportPath != null) {
            String failure = Report.writeAtomic(reportPath, report);
            if (failure != null) {
                err.println("spotless-cli: " + failure);
                out.println("spotless-cli status=ERROR executed=" + report.executedCount
                        + " violations=" + report.violationFiles.size()
                        + " errors=" + report.errorFiles.size());
                return 2;
            }
        }
        out.println("spotless-cli status=" + report.status
                + " executed=" + report.executedCount
                + " violations=" + report.violationFiles.size()
                + " errors=" + report.errorFiles.size());
        return switch (report.status) {
            case "PASS" -> 0;
            case "VIOLATION" -> 1;
            default -> 2;
        };
    }

    private static String parseArgs(String[] argv, Args args) {
        String error = null;
        Map<String, String> seenValues = new LinkedHashMap<>();
        boolean seenFlag = false;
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
            boolean isValueOption = switch (key) {
                case "--mode", "--repo-root", "--formatter-xml", "--import-order", "--files-from", "--report" -> true;
                default -> false;
            };
            if (key.equals("--remove-unused-imports")) {
                if (value != null) {
                    if (error == null) {
                        error = "invalid_arguments";
                    }
                } else {
                    if (seenFlag) {
                        if (error == null) {
                            error = "invalid_arguments";
                        }
                    }
                    seenFlag = true;
                    args.removeUnusedImports = true;
                }
                continue;
            }
            if (!isValueOption) {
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
            if (seenValues.containsKey(key)) {
                if (error == null) {
                    error = "invalid_arguments";
                }
                continue;
            }
            seenValues.put(key, value);
            switch (key) {
                case "--mode" -> args.mode = value;
                case "--repo-root" -> args.repoRoot = value;
                case "--formatter-xml" -> args.formatterXml = value;
                case "--import-order" -> args.importOrder = value;
                case "--files-from" -> args.filesFrom = value;
                case "--report" -> args.report = value;
                default -> {
                    // unreachable
                }
            }
        }
        return error;
    }

    private static boolean hasControlChars(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                return true;
            }
        }
        return false;
    }

    private static String readFilesFrom(String rawPath, List<String> out) {
        Path path;
        try {
            path = Paths.get(rawPath).toAbsolutePath().normalize();
            BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class);
            if (!attrs.isRegularFile() || attrs.size() > MAX_FILES_FROM_BYTES || !Files.isReadable(path)) {
                return "files_from_unreadable";
            }
        } catch (Exception e) {
            return "files_from_unreadable";
        }
        String content;
        try {
            content = decodeUtf8(Files.readAllBytes(path));
        } catch (Exception e) {
            return "files_from_unreadable";
        }
        if (content.startsWith("\uFEFF")) {
            content = content.substring(1);
        }
        for (String line : content.split("\n", -1)) {
            String value = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
            value = value.trim();
            if (!value.isEmpty()) {
                out.add(value);
            }
        }
        return null;
    }

    private static ResolvedFile resolveInput(String raw, Path rootGiven, Path rootReal) throws FileFailure {
        if (raw.indexOf('\0') >= 0) {
            throw new FileFailure("invalid_path", sanitizeDisplay(raw));
        }
        // P0-2: scan the raw path segments (both '/' and '\\') BEFORE any normalize()/toAbsolutePath().
        for (String segment : raw.split("[/\\\\]", -1)) {
            if (segment.equals("..")) {
                throw new FileFailure("path_outside_repo_root", sanitizeDisplay(raw));
            }
        }
        Path parsed;
        try {
            parsed = Paths.get(raw);
        } catch (Exception e) {
            throw new FileFailure("invalid_path", sanitizeDisplay(raw));
        }
        Path rel;
        if (parsed.isAbsolute()) {
            // Safe to normalize now: the raw path has no '..' segments.
            Path normalized = parsed.normalize();
            if (normalized.startsWith(rootGiven)) {
                rel = rootGiven.relativize(normalized);
            } else if (normalized.startsWith(rootReal)) {
                rel = rootReal.relativize(normalized);
            } else {
                throw new FileFailure("path_outside_repo_root", sanitizeDisplay(raw));
            }
        } else {
            rel = parsed.normalize();
            if (rel.toString().isEmpty() || rel.startsWith("..") || rel.isAbsolute()) {
                throw new FileFailure("path_outside_repo_root", sanitizeDisplay(raw));
            }
        }
        if (rel.getNameCount() == 0) {
            throw new FileFailure("path_outside_repo_root", sanitizeDisplay(raw));
        }
        for (Path segment : rel) {
            if (segment.toString().equals("..")) {
                throw new FileFailure("path_outside_repo_root", sanitizeDisplay(raw));
            }
        }
        String relPosix = toPosix(rel);
        Path candidate = rootReal.resolve(rel).normalize();
        if (!candidate.startsWith(rootReal) || candidate.equals(rootReal)) {
            throw new FileFailure("path_outside_repo_root", sanitizeDisplay(raw));
        }
        // Per-segment NOFOLLOW_LINKS check of intermediate directories and the file itself.
        Path current = rootReal;
        BasicFileAttributes attrs = null;
        for (int i = 0; i < rel.getNameCount(); i++) {
            current = current.resolve(rel.getName(i).toString());
            BasicFileAttributes segmentAttrs;
            try {
                segmentAttrs = Files.readAttributes(current, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (NoSuchFileException e) {
                throw new FileFailure("file_not_found", relPosix);
            } catch (AccessDeniedException e) {
                throw new FileFailure("file_unreadable", relPosix);
            } catch (IOException | SecurityException e) {
                throw new FileFailure("file_unreadable", relPosix);
            }
            if (segmentAttrs.isSymbolicLink()) {
                throw new FileFailure("symlink_not_allowed", relPosix);
            }
            boolean last = i == rel.getNameCount() - 1;
            if (!last && !segmentAttrs.isDirectory()) {
                throw new FileFailure("not_directory", relPosix);
            }
            attrs = segmentAttrs;
        }
        if (attrs == null) {
            throw new FileFailure("path_outside_repo_root", sanitizeDisplay(raw));
        }
        if (!attrs.isRegularFile()) {
            throw new FileFailure("not_regular_file", relPosix);
        }
        if (!candidate.getFileName().toString().endsWith(".java")) {
            throw new FileFailure("not_java_file", relPosix);
        }
        if (attrs.size() > MAX_SOURCE_FILE_BYTES) {
            throw new FileFailure("file_too_large", relPosix);
        }
        try {
            Path real = candidate.toRealPath();
            if (!real.startsWith(rootReal)) {
                throw new FileFailure("symlink_not_allowed", relPosix);
            }
        } catch (IOException | SecurityException e) {
            throw new FileFailure("file_unreadable", relPosix);
        }
        if (!Files.isReadable(candidate)) {
            throw new FileFailure("file_unreadable", relPosix);
        }
        return new ResolvedFile(candidate, relPosix);
    }

    private static void verifyNoSymlinkUnderRoot(Path rootReal, Path rel, String relPosix) throws FileFailure {
        Path current = rootReal;
        for (int i = 0; i < rel.getNameCount(); i++) {
            current = current.resolve(rel.getName(i).toString());
            BasicFileAttributes attrs;
            try {
                attrs = Files.readAttributes(current, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (NoSuchFileException e) {
                throw new FileFailure("file_not_found", relPosix);
            } catch (IOException | SecurityException e) {
                throw new FileFailure("file_unreadable", relPosix);
            }
            if (attrs.isSymbolicLink()) {
                throw new FileFailure("symlink_not_allowed", relPosix);
            }
            boolean last = i == rel.getNameCount() - 1;
            if (!last && !attrs.isDirectory()) {
                throw new FileFailure("not_directory", relPosix);
            }
            if (last && !attrs.isRegularFile()) {
                throw new FileFailure("not_regular_file", relPosix);
            }
        }
    }

    private static boolean hasDotDotSegment(String raw) {
        if (raw == null) {
            return false;
        }
        for (String segment : raw.split("[/\\\\]", -1)) {
            if (segment.equals("..")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isInsideRepoRoot(Path reportAbs, Path repoRootGiven, Path repoRootReal) {
        if (reportAbs.startsWith(repoRootGiven) || reportAbs.startsWith(repoRootReal)) {
            return true;
        }
        Path cur = reportAbs.getRoot();
        if (cur != null) {
            for (Path segment : reportAbs) {
                cur = cur.resolve(segment.toString());
                try {
                    if (Files.isSymbolicLink(cur)) {
                        Path real = cur.toRealPath();
                        if (real.startsWith(repoRootReal)) {
                            return true;
                        }
                    }
                } catch (IOException | SecurityException e) {
                    // dangling or unreadable symlink: treat as unsafe
                    return true;
                }
            }
        }
        return canonicalish(reportAbs).startsWith(repoRootReal);
    }

    private static Path canonicalish(Path absolute) {
        Path current = absolute;
        java.util.Deque<Path> tail = new java.util.ArrayDeque<>();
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

    private static final class TooLargeException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    private static final class UnsafePathException extends IOException {
        private static final long serialVersionUID = 1L;
        final String code;

        UnsafePathException(String code) {
            super(code);
            this.code = code;
        }
    }

    private static byte[] readBounded(Path path, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0;
        try (InputStream in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new TooLargeException();
                }
                out.write(buffer, 0, read);
            }
        }
        return out.toByteArray();
    }

    private static String toPosix(Path rel) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rel.getNameCount(); i++) {
            if (i > 0) {
                sb.append('/');
            }
            sb.append(rel.getName(i).toString());
        }
        return sb.toString();
    }

    private static String sanitizeDisplay(String raw) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length() && sb.length() < MAX_PATH_DISPLAY; i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                sb.append('?');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String decodeUtf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }

    private static String detectLineEnding(String text) {
        int crlf = 0;
        int lf = 0;
        int cr = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\r') {
                if (i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                    crlf++;
                    i++;
                } else {
                    cr++;
                }
            } else if (c == '\n') {
                lf++;
            }
        }
        if (crlf > 0 && crlf >= lf && crlf >= cr) {
            return "\r\n";
        }
        if (cr > 0 && cr > lf && cr > crlf) {
            return "\r";
        }
        return "\n";
    }

    private static void writeAtomic(Path target, byte[] bytes) throws IOException {
        Path parent = target.getParent();
        if (parent == null) {
            throw new IOException("missing parent");
        }
        if (Files.isSymbolicLink(target)) {
            throw new UnsafePathException("symlink_not_allowed");
        }
        if (Files.isSymbolicLink(parent)) {
            throw new UnsafePathException("symlink_not_allowed");
        }
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            BasicFileAttributes existing = Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (existing.isSymbolicLink()) {
                throw new UnsafePathException("symlink_not_allowed");
            }
            if (!existing.isRegularFile()) {
                throw new IOException("target not regular file");
            }
        }
        Path tmp = Files.createTempFile(parent, "." + target.getFileName().toString() + ".", ".tmp");
        boolean moved = false;
        try {
            Files.write(tmp, bytes);
            try {
                PosixFileAttributes attrs = Files.readAttributes(target, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                try {
                    Files.setPosixFilePermissions(tmp, attrs.permissions());
                } catch (UnsupportedOperationException | IOException ignored) {
                    // preserve permissions when supported only
                }
            } catch (UnsupportedOperationException | IOException ignored) {
                // non-POSIX filesystem
            }
            // Re-check immediately before atomic replacement (never replace a symlink target).
            if (Files.isSymbolicLink(target) || Files.isSymbolicLink(parent)) {
                throw new UnsafePathException("symlink_not_allowed");
            }
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                BasicFileAttributes existing = Files.readAttributes(target, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (existing.isSymbolicLink()) {
                    throw new UnsafePathException("symlink_not_allowed");
                }
                if (!existing.isRegularFile()) {
                    throw new IOException("target not regular file");
                }
            }
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                throw new IOException("atomic move not supported");
            }
            moved = true;
        } finally {
            if (!moved) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                    // best effort cleanup
                }
            }
        }
    }

    private static void closeQuietly(List<FormatterStep> steps) {
        for (FormatterStep step : steps) {
            try {
                step.close();
            } catch (Exception ignored) {
                // best effort
            }
        }
    }
}
