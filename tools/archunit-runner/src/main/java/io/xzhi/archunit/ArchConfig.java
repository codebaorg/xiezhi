package io.xzhi.archunit;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Strict, validated configuration for the built-in DDD rules. */
final class ArchConfig {
    static final String RULE_DOMAIN_FORBIDDEN = "domain_forbidden_dependency";
    static final String RULE_PACKAGE_CYCLE = "package_cycle";

    static final class ConfigException extends Exception {
        private static final long serialVersionUID = 1L;

        ConfigException(String message) {
            super(message);
        }
    }

    final List<String> basePackages;
    final List<String> domainPackages;
    final List<String> servicePackages;
    final List<String> infraPackages;
    final List<String> forbiddenDomainImports;
    final boolean checkCycles;

    private ArchConfig(List<String> basePackages, List<String> domainPackages, List<String> servicePackages,
            List<String> infraPackages, List<String> forbiddenDomainImports, boolean checkCycles) {
        this.basePackages = basePackages;
        this.domainPackages = domainPackages;
        this.servicePackages = servicePackages;
        this.infraPackages = infraPackages;
        this.forbiddenDomainImports = forbiddenDomainImports;
        this.checkCycles = checkCycles;
    }

    static ArchConfig parse(String json) throws ConfigException {
        Object parsed;
        try {
            parsed = Json.parse(json);
        } catch (Json.JsonException e) {
            throw new ConfigException("invalid_json");
        }
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new ConfigException("config_not_object");
        }
        for (Object key : map.keySet()) {
            if (!(key instanceof String name)) {
                throw new ConfigException("invalid_config");
            }
            switch (name) {
                case "schema_version", "base_package", "base_packages", "domain_packages", "service_packages",
                        "infra_packages", "forbidden_domain_imports", "check_cycles" -> {
                    // known
                }
                default -> throw new ConfigException("unknown_config_field");
            }
        }
        boolean multiRoot = false;
        if (map.containsKey("schema_version")) {
            Object version = map.get("schema_version");
            if (!(version instanceof Json.Number num) || !(num.raw.equals("1") || num.raw.equals("2"))) {
                throw new ConfigException("unsupported_schema_version");
            }
            multiRoot = ((Json.Number) version).raw.equals("2");
        }
        if (multiRoot ? map.containsKey("base_package") : map.containsKey("base_packages")) {
            throw new ConfigException("invalid_base_package");
        }
        List<String> bases;
        if (multiRoot) {
            bases = optionalPackages(map, "base_packages", List.of());
            if (bases.isEmpty()) { throw new ConfigException("invalid_base_package"); }
        } else {
            String base = requireString(map, "base_package", true);
            if (!isValidPackage(base)) { throw new ConfigException("invalid_base_package"); }
            bases = List.of(base);
        }
        String base = bases.get(0);
        List<String> domain = optionalPackages(map, "domain_packages", List.of(base + ".domain"));
        List<String> service = optionalPackages(map, "service_packages", List.of(base + ".service"));
        List<String> infra = optionalPackages(map, "infra_packages",
                List.of(base + ".infra", base + ".infrastructure"));
        List<String> forbidden;
        if (map.containsKey("forbidden_domain_imports")) {
            forbidden = optionalPackages(map, "forbidden_domain_imports", List.of());
        } else {
            Set<String> merged = new LinkedHashSet<>(service);
            merged.addAll(infra);
            forbidden = new ArrayList<>(merged);
        }
        boolean checkCycles = true;
        if (map.containsKey("check_cycles")) {
            Object value = map.get("check_cycles");
            if (!(value instanceof Boolean b)) {
                throw new ConfigException("invalid_check_cycles");
            }
            checkCycles = b;
        }
        ArchConfig config = new ArchConfig(bases, domain, service, infra, forbidden, checkCycles);
        if (config.activeRuleIds().isEmpty()) {
            throw new ConfigException("no_active_rules");
        }
        return config;
    }

    List<String> activeRuleIds() {
        List<String> ids = new ArrayList<>();
        if (!domainPackages.isEmpty() && !forbiddenDomainImports.isEmpty()) {
            ids.add(RULE_DOMAIN_FORBIDDEN);
        }
        if (checkCycles) {
            ids.add(RULE_PACKAGE_CYCLE);
        }
        return ids;
    }

    private static String requireString(Map<?, ?> map, String key, boolean required) throws ConfigException {
        if (!map.containsKey(key)) {
            if (required) {
                throw new ConfigException("missing_" + key);
            }
            return null;
        }
        Object value = map.get(key);
        if (!(value instanceof String s) || s.isEmpty()) {
            throw new ConfigException("invalid_" + key);
        }
        return s;
    }

    private static List<String> optionalPackages(Map<?, ?> map, String key, List<String> defaults)
            throws ConfigException {
        if (!map.containsKey(key)) {
            return List.copyOf(defaults);
        }
        Object value = map.get(key);
        if (!(value instanceof List<?> list)) {
            throw new ConfigException("invalid_" + key);
        }
        if (list.size() > 256) {
            throw new ConfigException("invalid_" + key);
        }
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof String s) || !isValidPackage(s)) {
                throw new ConfigException("invalid_" + key);
            }
            out.add(s);
        }
        return List.copyOf(out);
    }

    static boolean isValidPackage(String value) {
        if (value == null || value.isEmpty() || value.length() > 1024) {
            return false;
        }
        String[] segments = value.split("\\.", -1);
        for (String segment : segments) {
            if (segment.isEmpty()) {
                return false;
            }
            if (!Character.isJavaIdentifierStart(segment.charAt(0))) {
                return false;
            }
            for (int i = 1; i < segment.length(); i++) {
                if (!Character.isJavaIdentifierPart(segment.charAt(i))) {
                    return false;
                }
            }
            switch (segment) {
                case "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class",
                        "const", "continue", "default", "do", "double", "else", "enum", "extends", "final",
                        "finally", "float", "for", "goto", "if", "implements", "import", "instanceof", "int",
                        "interface", "long", "native", "new", "package", "private", "protected", "public",
                        "return", "short", "static", "strictfp", "super", "switch", "synchronized", "this",
                        "throw", "throws", "transient", "try", "void", "volatile", "while", "true", "false",
                        "null", "_" -> {
                    return false;
                }
                default -> {
                    // valid segment
                }
            }
        }
        return true;
    }
}
