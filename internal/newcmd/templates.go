package newcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"xiezhi/internal/config"
	"xiezhi/internal/strictjson"
)

const (
	// DefaultTemplate is the built-in zero-governance-dependency Java DDD template.
	DefaultTemplate = "java-ddd-multimodule"
	// BuiltinTemplateVersion versions the built-in java-ddd-multimodule skeleton.
	BuiltinTemplateVersion = "1.0.0"

	// External template bounds.
	MaxTemplateFiles           = 256
	MaxTemplateDirs            = 128
	MaxTemplateDepth           = 16
	MaxTemplateFileBytes int64 = 1 << 20 // 1 MiB
	MaxTemplateTotalSize int64 = 8 << 20 // 8 MiB
)

var allowedPlaceholders = map[string]bool{
	"{{PROJECT_NAME}}": true,
	"{{GROUP_ID}}":     true,
	"{{ARTIFACT_ID}}":  true,
	"{{PACKAGE_PATH}}": true,
	"{{JAVA_VERSION}}": true,
	"{{CLASS_PREFIX}}": true,
}

type templateMeta struct {
	TemplateID      string
	TemplateVersion string
	Files           []templateFile
}

type templateFile struct {
	RelPath string
	Content []byte
}

func loadTemplate(spec string) (templateMeta, error) {
	if spec == "" || spec == DefaultTemplate {
		return builtinJavaDDDTemplate(), nil
	}
	return loadExternalTemplate(spec)
}

func builtinJavaDDDTemplate() templateMeta {
	var files []templateFile

	files = append(files,
		templateFile{RelPath: ".gitignore", Content: []byte(tmplGitignore)},
		templateFile{RelPath: ".xiezhi/config.yaml", Content: []byte(tmplXiezhiConfigYAML)},
		templateFile{RelPath: "pom.xml", Content: []byte(tmplRootPOM)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-api/pom.xml", Content: []byte(tmplModuleAPIPOM)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-api/src/main/java/{{PACKAGE_PATH}}/api/{{CLASS_PREFIX}}ApiMarker.java", Content: []byte(tmplAPIMarkerJava)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-api/src/test/java/{{PACKAGE_PATH}}/api/{{CLASS_PREFIX}}ApiMarkerTest.java", Content: []byte(tmplAPIMarkerTestJava)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-domain/pom.xml", Content: []byte(tmplModuleDomainPOM)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-domain/src/main/java/{{PACKAGE_PATH}}/domain/{{CLASS_PREFIX}}Entity.java", Content: []byte(tmplDomainEntityJava)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-domain/src/test/java/{{PACKAGE_PATH}}/domain/{{CLASS_PREFIX}}EntityTest.java", Content: []byte(tmplDomainEntityTestJava)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-app/pom.xml", Content: []byte(tmplModuleAppPOM)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-app/src/main/java/{{PACKAGE_PATH}}/app/{{CLASS_PREFIX}}Service.java", Content: []byte(tmplAppServiceJava)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-app/src/test/java/{{PACKAGE_PATH}}/app/{{CLASS_PREFIX}}ServiceTest.java", Content: []byte(tmplAppServiceTestJava)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-infra/pom.xml", Content: []byte(tmplModuleInfraPOM)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-infra/src/main/java/{{PACKAGE_PATH}}/infra/{{CLASS_PREFIX}}Repository.java", Content: []byte(tmplInfraRepoJava)},
		templateFile{RelPath: "{{ARTIFACT_ID}}-infra/src/test/java/{{PACKAGE_PATH}}/infra/{{CLASS_PREFIX}}RepositoryTest.java", Content: []byte(tmplInfraRepoTestJava)},
	)
	return templateMeta{
		TemplateID:      DefaultTemplate,
		TemplateVersion: BuiltinTemplateVersion,
		Files:           files,
	}
}

type externalTemplateMetaJSON struct {
	TemplateID      *string `json:"template_id"`
	TemplateVersion *string `json:"template_version"`
}

func loadExternalTemplate(dir string) (templateMeta, error) {
	if err := validateRawDirPath(dir); err != nil {
		return templateMeta{}, errors.New("template_path_invalid")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return templateMeta{}, errors.New("template_path_invalid")
	}
	if err := validateNoSymlinkChain(abs, false); err != nil {
		switch err.Error() {
		case "path_not_found":
			return templateMeta{}, errors.New("template_not_found")
		case "symlink_rejected", "symlink_parent_rejected":
			return templateMeta{}, errors.New("template_symlink_forbidden")
		case "parent_not_directory":
			return templateMeta{}, errors.New("template_not_directory")
		default:
			return templateMeta{}, errors.New("template_stat_failed")
		}
	}
	lfi, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return templateMeta{}, errors.New("template_not_found")
		}
		return templateMeta{}, errors.New("template_stat_failed")
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return templateMeta{}, errors.New("template_symlink_forbidden")
	}
	if !lfi.IsDir() {
		return templateMeta{}, errors.New("template_not_directory")
	}

	root, err := os.OpenRoot(abs)
	if err != nil {
		return templateMeta{}, errors.New("template_open_failed")
	}
	defer root.Close()

	meta := templateMeta{
		TemplateID:      sanitizeTemplateID(filepath.Base(abs)),
		TemplateVersion: "external",
	}

	var totalBytes int64
	var fileCount int
	var dirCount int
	var walkErr error
	var walkDir func(relDir string, depth int)
	walkDir = func(relDir string, depth int) {
		if walkErr != nil {
			return
		}
		if depth > MaxTemplateDepth {
			walkErr = errors.New("template_depth_exceeded")
			return
		}
		openPath := "."
		if relDir != "" {
			openPath = relDir
		}
		df, err := root.Open(openPath)
		if err != nil {
			walkErr = errors.New("template_read_failed")
			return
		}
		entries, err := df.ReadDir(-1)
		_ = df.Close()
		if err != nil {
			walkErr = errors.New("template_read_failed")
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, ent := range entries {
			name := ent.Name()
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\\/\x00") || hasControlChar(name) {
				walkErr = errors.New("template_unsafe_path")
				return
			}
			if name == ".git" {
				walkErr = errors.New("template_git_dir_forbidden")
				return
			}
			rel := name
			if relDir != "" {
				rel = relDir + "/" + name
			}
			fi, err := root.Lstat(rel)
			if err != nil {
				walkErr = errors.New("template_stat_failed")
				return
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				walkErr = errors.New("template_symlink_forbidden")
				return
			}
			if fi.IsDir() {
				dirCount++
				if dirCount > MaxTemplateDirs {
					walkErr = errors.New("template_too_many_dirs")
					return
				}
				walkDir(rel, depth+1)
				continue
			}
			if !fi.Mode().IsRegular() {
				walkErr = errors.New("template_non_regular_file_forbidden")
				return
			}
			if fi.Size() > MaxTemplateFileBytes {
				walkErr = errors.New("template_file_too_large")
				return
			}
			fileCount++
			if fileCount > MaxTemplateFiles {
				walkErr = errors.New("template_too_many_files")
				return
			}
			f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				if errors.Is(err, syscall.ELOOP) {
					walkErr = errors.New("template_symlink_forbidden")
					return
				}
				walkErr = errors.New("template_read_failed")
				return
			}
			ffi, sErr := f.Stat()
			if sErr != nil || !ffi.Mode().IsRegular() {
				_ = f.Close()
				walkErr = errors.New("template_non_regular_file_forbidden")
				return
			}
			if ffi.Size() > MaxTemplateFileBytes {
				_ = f.Close()
				walkErr = errors.New("template_file_too_large")
				return
			}
			data, rErr := io.ReadAll(io.LimitReader(f, MaxTemplateFileBytes+1))
			_ = f.Close()
			if rErr != nil {
				walkErr = errors.New("template_read_failed")
				return
			}
			if int64(len(data)) > MaxTemplateFileBytes {
				walkErr = errors.New("template_file_too_large")
				return
			}
			totalBytes += int64(len(data))
			if totalBytes > MaxTemplateTotalSize {
				walkErr = errors.New("template_total_too_large")
				return
			}
			if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
				walkErr = errors.New("template_invalid_encoding")
				return
			}
			if rel == "template.json" {
				var m externalTemplateMetaJSON
				if err := strictjson.UnmarshalStrict(data, strictjson.Options{
					MaxBytes: 16 << 10, MaxDepth: 4, MaxElements: 32,
				}, &m); err != nil {
					walkErr = errors.New("template_metadata_invalid")
					return
				}
				if m.TemplateID != nil && *m.TemplateID != "" {
					if !validIdentifier(*m.TemplateID, 64) {
						walkErr = errors.New("template_metadata_invalid")
						return
					}
					meta.TemplateID = *m.TemplateID
				}
				if m.TemplateVersion != nil && *m.TemplateVersion != "" {
					if !validTemplateVersion(*m.TemplateVersion) {
						walkErr = errors.New("template_metadata_invalid")
						return
					}
					meta.TemplateVersion = *m.TemplateVersion
				}
				continue
			}
			if err := validatePlaceholders(rel); err != nil {
				walkErr = err
				return
			}
			if err := validatePlaceholders(string(data)); err != nil {
				walkErr = err
				return
			}
			meta.Files = append(meta.Files, templateFile{RelPath: rel, Content: data})
		}
	}
	walkDir("", 0)
	if walkErr != nil {
		return templateMeta{}, walkErr
	}
	if len(meta.Files) == 0 {
		return templateMeta{}, errors.New("template_empty")
	}
	return meta, nil
}

func validatePlaceholders(s string) error {
	idx := 0
	for {
		open := strings.Index(s[idx:], "{{")
		if open < 0 {
			return nil
		}
		start := idx + open
		closeIdx := strings.Index(s[start+2:], "}}")
		if closeIdx < 0 {
			return errors.New("template_injection_rejected")
		}
		end := start + 2 + closeIdx + 2
		tok := s[start:end]
		if !allowedPlaceholders[tok] {
			return errors.New("template_injection_rejected")
		}
		idx = end
	}
}

func renderTemplateString(s string, vars map[string]string) (string, error) {
	if err := validatePlaceholders(s); err != nil {
		return "", err
	}
	out := s
	for k, v := range vars {
		out = strings.ReplaceAll(out, k, v)
	}
	if strings.Contains(out, "{{") || strings.Contains(out, "}}") {
		return "", errors.New("template_unresolved_placeholder")
	}
	return out, nil
}

func buildCompilerProperties(javaVersion string) string {
	if javaVersion == "8" {
		return "        <maven.compiler.source>8</maven.compiler.source>\n        <maven.compiler.target>8</maven.compiler.target>"
	}
	return fmt.Sprintf("        <maven.compiler.release>%s</maven.compiler.release>", javaVersion)
}

func renderTemplateFiles(meta templateMeta, opts normalizedOptions) ([]templateFile, error) {
	packagePath := strings.ReplaceAll(opts.GroupID, ".", "/")
	classPrefix := toPascalCase(opts.ArtifactID)
	vars := map[string]string{
		"{{PROJECT_NAME}}": opts.Name,
		"{{GROUP_ID}}":     opts.GroupID,
		"{{ARTIFACT_ID}}":  opts.ArtifactID,
		"{{PACKAGE_PATH}}": packagePath,
		"{{JAVA_VERSION}}": opts.JavaVersion,
		"{{CLASS_PREFIX}}": classPrefix,
	}

	seen := make(map[string]bool, len(meta.Files)+1)
	out := make([]templateFile, 0, len(meta.Files)+1)
	for _, tf := range meta.Files {
		rel, err := renderTemplateString(tf.RelPath, vars)
		if err != nil {
			return nil, err
		}
		if err := validateSafeRelFilePath(rel); err != nil {
			return nil, errors.New("template_unsafe_output_path")
		}
		if rel == ManifestRelPath {
			return nil, errors.New("template_manifest_collision")
		}
		if seen[rel] {
			return nil, errors.New("template_duplicate_output_path")
		}
		seen[rel] = true

		content := string(tf.Content)
		if meta.TemplateID == DefaultTemplate && rel == "pom.xml" {
			content = strings.ReplaceAll(content, "<!--XZHI_COMPILER_PROPS-->", buildCompilerProperties(opts.JavaVersion))
		}
		rendered, err := renderTemplateString(content, vars)
		if err != nil {
			return nil, err
		}
		if meta.TemplateID == DefaultTemplate && rel == config.DefaultConfigYAMLRel {
			if _, cfgErr := config.ParseYAMLBytes([]byte(rendered)); cfgErr != nil {
				return nil, fmt.Errorf("generated_config_invalid: %w", cfgErr)
			}
		}
		out = append(out, templateFile{RelPath: rel, Content: []byte(rendered)})
	}

	// Build non-sensitive generation manifest (no absolute paths, no env vars).
	manifest := generationManifest{
		SchemaVersion:       SchemaVersion,
		TemplateID:          meta.TemplateID,
		TemplateVersion:     meta.TemplateVersion,
		ConfigSchemaVersion: 1,
		Params: manifestParams{
			Name:        opts.Name,
			GroupID:     opts.GroupID,
			ArtifactID:  opts.ArtifactID,
			JavaVersion: opts.JavaVersion,
		},
	}
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, errors.New("manifest_marshal_failed")
	}
	mb = append(mb, '\n')
	out = append(out, templateFile{RelPath: ManifestRelPath, Content: mb})

	sort.Slice(out, func(i, j int) bool { return out[i].RelPath < out[j].RelPath })
	return out, nil
}

type generationManifest struct {
	SchemaVersion       int            `json:"schema_version"`
	TemplateID          string         `json:"template_id"`
	TemplateVersion     string         `json:"template_version"`
	ConfigSchemaVersion int            `json:"config_schema_version"`
	Params              manifestParams `json:"params"`
}

type manifestParams struct {
	Name        string `json:"name"`
	GroupID     string `json:"group_id"`
	ArtifactID  string `json:"artifact_id"`
	JavaVersion string `json:"java_version"`
}

func validateSafeRelFilePath(rel string) error {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") || hasControlChar(rel) {
		return errors.New("unsafe_rel_path")
	}
	if path.Clean(rel) != rel {
		return errors.New("unsafe_rel_path")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || seg == ".git" {
			return errors.New("unsafe_rel_path")
		}
	}
	return nil
}

func sanitizeTemplateID(base string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return "external-template"
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func validTemplateVersion(v string) bool {
	if len(v) == 0 || len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func toPascalCase(artifactID string) string {
	parts := strings.Split(artifactID, "-")
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteByte(strings.ToUpper(p[:1])[0])
		if len(p) > 1 {
			b.WriteString(p[1:])
		}
	}
	out := b.String()
	if out == "" {
		return "App"
	}
	return out
}

const tmplGitignore = `target/
.idea/
*.iml
.vscode/
.DS_Store
*.log
.xiezhi/backups/
`

// tmplXiezhiConfigYAML matches migratecmd's canonical schema_version: 1 format
// so `xzhi migrate --to-version 1` immediately reports changed: false.
const tmplXiezhiConfigYAML = `schema_version: 1
glob_engine: doublestar
project:
  name: "{{PROJECT_NAME}}"
rules:
  gitleaks: block
  fastcheck: warn
  commit_msg: block
  pmd: warn
  spotless: warn
  archunit: warn
  enforcer: warn
protected_paths:
  - pattern: "**/src/main/resources/db/migration/V*.sql"
    allow_actions: ["add"]
  - pattern: "**/*-api/src/main/java/**"
    allow_actions: ["add", "modify"]
path_hints:
  - mq-idempotency
  - mybatis-xml
  - domain-boundary
  - migration-sql
  - api-contract
agent_hooks:
  allow_continue: false
  stop_max_retries: 0
  step_timeout_seconds: 30
  total_timeout_seconds: 60
  max_output_lines: 50
`

const tmplRootPOM = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <groupId>{{GROUP_ID}}</groupId>
    <artifactId>{{ARTIFACT_ID}}</artifactId>
    <version>0.1.0-SNAPSHOT</version>
    <packaging>pom</packaging>
    <name>{{PROJECT_NAME}}</name>

    <modules>
        <module>{{ARTIFACT_ID}}-api</module>
        <module>{{ARTIFACT_ID}}-domain</module>
        <module>{{ARTIFACT_ID}}-app</module>
        <module>{{ARTIFACT_ID}}-infra</module>
    </modules>

    <properties>
        <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
<!--XZHI_COMPILER_PROPS-->
        <junit.jupiter.version>5.10.3</junit.jupiter.version>
    </properties>

    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>org.junit</groupId>
                <artifactId>junit-bom</artifactId>
                <version>${junit.jupiter.version}</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>

    <build>
        <pluginManagement>
            <plugins>
                <plugin>
                    <groupId>org.apache.maven.plugins</groupId>
                    <artifactId>maven-compiler-plugin</artifactId>
                    <version>3.13.0</version>
                </plugin>
                <plugin>
                    <groupId>org.apache.maven.plugins</groupId>
                    <artifactId>maven-surefire-plugin</artifactId>
                    <version>3.2.5</version>
                </plugin>
            </plugins>
        </pluginManagement>
    </build>
</project>
`

const tmplModuleAPIPOM = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <parent>
        <groupId>{{GROUP_ID}}</groupId>
        <artifactId>{{ARTIFACT_ID}}</artifactId>
        <version>0.1.0-SNAPSHOT</version>
    </parent>

    <artifactId>{{ARTIFACT_ID}}-api</artifactId>

    <dependencies>
        <dependency>
            <groupId>org.junit.jupiter</groupId>
            <artifactId>junit-jupiter</artifactId>
            <scope>test</scope>
        </dependency>
    </dependencies>
</project>
`

const tmplModuleDomainPOM = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <parent>
        <groupId>{{GROUP_ID}}</groupId>
        <artifactId>{{ARTIFACT_ID}}</artifactId>
        <version>0.1.0-SNAPSHOT</version>
    </parent>

    <artifactId>{{ARTIFACT_ID}}-domain</artifactId>

    <dependencies>
        <dependency>
            <groupId>org.junit.jupiter</groupId>
            <artifactId>junit-jupiter</artifactId>
            <scope>test</scope>
        </dependency>
    </dependencies>
</project>
`

const tmplModuleAppPOM = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <parent>
        <groupId>{{GROUP_ID}}</groupId>
        <artifactId>{{ARTIFACT_ID}}</artifactId>
        <version>0.1.0-SNAPSHOT</version>
    </parent>

    <artifactId>{{ARTIFACT_ID}}-app</artifactId>

    <dependencies>
        <dependency>
            <groupId>{{GROUP_ID}}</groupId>
            <artifactId>{{ARTIFACT_ID}}-api</artifactId>
            <version>${project.version}</version>
        </dependency>
        <dependency>
            <groupId>{{GROUP_ID}}</groupId>
            <artifactId>{{ARTIFACT_ID}}-domain</artifactId>
            <version>${project.version}</version>
        </dependency>
        <dependency>
            <groupId>org.junit.jupiter</groupId>
            <artifactId>junit-jupiter</artifactId>
            <scope>test</scope>
        </dependency>
    </dependencies>
</project>
`

const tmplModuleInfraPOM = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <parent>
        <groupId>{{GROUP_ID}}</groupId>
        <artifactId>{{ARTIFACT_ID}}</artifactId>
        <version>0.1.0-SNAPSHOT</version>
    </parent>

    <artifactId>{{ARTIFACT_ID}}-infra</artifactId>

    <dependencies>
        <dependency>
            <groupId>{{GROUP_ID}}</groupId>
            <artifactId>{{ARTIFACT_ID}}-domain</artifactId>
            <version>${project.version}</version>
        </dependency>
        <dependency>
            <groupId>org.junit.jupiter</groupId>
            <artifactId>junit-jupiter</artifactId>
            <scope>test</scope>
        </dependency>
    </dependencies>
</project>
`

const tmplAPIMarkerJava = `package {{GROUP_ID}}.api;

public final class {{CLASS_PREFIX}}ApiMarker {
    private {{CLASS_PREFIX}}ApiMarker() {
    }

    public static String contractName() {
        return "{{PROJECT_NAME}}-api";
    }
}
`

const tmplAPIMarkerTestJava = `package {{GROUP_ID}}.api;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class {{CLASS_PREFIX}}ApiMarkerTest {
    @Test
    void returnsContractName() {
        assertEquals("{{PROJECT_NAME}}-api", {{CLASS_PREFIX}}ApiMarker.contractName());
    }
}
`

const tmplDomainEntityJava = `package {{GROUP_ID}}.domain;

import java.util.Objects;

public final class {{CLASS_PREFIX}}Entity {
    private final String id;

    public {{CLASS_PREFIX}}Entity(String id) {
        this.id = Objects.requireNonNull(id, "id must not be null");
    }

    public String getId() {
        return id;
    }
}
`

const tmplDomainEntityTestJava = `package {{GROUP_ID}}.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class {{CLASS_PREFIX}}EntityTest {
    @Test
    void keepsIdentifier() {
        {{CLASS_PREFIX}}Entity entity = new {{CLASS_PREFIX}}Entity("id-1");
        assertEquals("id-1", entity.getId());
    }
}
`

const tmplAppServiceJava = `package {{GROUP_ID}}.app;

import {{GROUP_ID}}.api.{{CLASS_PREFIX}}ApiMarker;
import {{GROUP_ID}}.domain.{{CLASS_PREFIX}}Entity;

public final class {{CLASS_PREFIX}}Service {
    public String describe({{CLASS_PREFIX}}Entity entity) {
        return {{CLASS_PREFIX}}ApiMarker.contractName() + ":" + entity.getId();
    }
}
`

const tmplAppServiceTestJava = `package {{GROUP_ID}}.app;

import static org.junit.jupiter.api.Assertions.assertEquals;

import {{GROUP_ID}}.domain.{{CLASS_PREFIX}}Entity;
import org.junit.jupiter.api.Test;

class {{CLASS_PREFIX}}ServiceTest {
    @Test
    void describesEntity() {
        {{CLASS_PREFIX}}Service service = new {{CLASS_PREFIX}}Service();
        assertEquals("{{PROJECT_NAME}}-api:42", service.describe(new {{CLASS_PREFIX}}Entity("42")));
    }
}
`

const tmplInfraRepoJava = `package {{GROUP_ID}}.infra;

import {{GROUP_ID}}.domain.{{CLASS_PREFIX}}Entity;

public final class {{CLASS_PREFIX}}Repository {
    public {{CLASS_PREFIX}}Entity findById(String id) {
        return new {{CLASS_PREFIX}}Entity(id);
    }
}
`

const tmplInfraRepoTestJava = `package {{GROUP_ID}}.infra;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class {{CLASS_PREFIX}}RepositoryTest {
    @Test
    void findsEntityById() {
        {{CLASS_PREFIX}}Repository repo = new {{CLASS_PREFIX}}Repository();
        assertEquals("repo-1", repo.findById("repo-1").getId());
    }
}
`
