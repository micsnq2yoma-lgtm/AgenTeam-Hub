//! Manifest v1 schema, path safety, four-layer allowlist, hard denylist,
//! bidirectional content-addressed integrity, and server-side static DLP
//! secret scanner for organization team bundles (ISS-020).

use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::zip_reader::{parse_strict_zip, ZipError, MAX_ARCHIVE_BYTES};

pub const MANIFEST_ENTRY_NAME: &str = "agenteam-team.json";
pub const MAX_MANIFEST_FILES: usize = 256;
pub const MAX_IDENTITY_MD_BYTES: usize = 4096;
const MAX_LOGICAL_PATH_BYTES: usize = 240;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    PayloadTooLarge(String),
    InvalidBundle(String),
    DlpBlocked { path: String, rule: &'static str },
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ValidationError::PayloadTooLarge(msg) => write!(f, "{msg}"),
            ValidationError::InvalidBundle(msg) => write!(f, "{msg}"),
            ValidationError::DlpBlocked { path, rule } => write!(
                f,
                "DLP secret scan rejected bundle: rule={rule} path={path}"
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedBundle {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub icon_key: String,
    pub manifest_json: Value,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub unpacked_size: i64,
    pub file_count: i32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleManifestV1 {
    schema_version: u32,
    bundle_slug: String,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_icon_key")]
    icon_key: String,
    permission_policy: String,
    #[serde(default)]
    include_topics: bool,
    team: ManifestTeam,
    employees: Vec<ManifestEmployee>,
    #[serde(default)]
    skills: Vec<ManifestSkill>,
    files: Vec<ManifestFile>,
}

fn default_icon_key() -> String {
    "users".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestTeam {
    name: String,
    #[serde(default)]
    icon: String,
    permission_mode: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestEmployee {
    role_key: String,
    name: String,
    #[serde(default)]
    is_lead: bool,
    #[serde(default)]
    identity_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestSkill {
    name: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestFile {
    path: String,
    sha256: String,
    size: u64,
    #[serde(default)]
    kind: Option<String>,
}

pub fn validate_bundle_zip(archive_bytes: &[u8]) -> Result<ValidatedBundle, ValidationError> {
    if archive_bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(ValidationError::PayloadTooLarge(
            "bundle archive exceeds 8 MiB limit".into(),
        ));
    }

    let parsed = parse_strict_zip(archive_bytes).map_err(|e| match e {
        ZipError::ArchiveTooLarge => ValidationError::PayloadTooLarge(e.to_string()),
        other => ValidationError::InvalidBundle(other.to_string()),
    })?;

    let mut manifest_bytes: Option<&[u8]> = None;
    let mut objects: HashMap<&str, &[u8]> = HashMap::new();

    for entry in &parsed.entries {
        if entry.name == MANIFEST_ENTRY_NAME {
            manifest_bytes = Some(&entry.bytes);
            continue;
        }
        let Some(hash) = entry.name.strip_prefix("objects/") else {
            return Err(ValidationError::InvalidBundle(format!(
                "disallowed archive entry outside agenteam-team.json and objects/<sha256>: {}",
                entry.name
            )));
        };
        if !is_lower_sha256_hex(hash) {
            return Err(ValidationError::InvalidBundle(format!(
                "object entry name must be 64 lowercase hex chars: {}",
                entry.name
            )));
        }
        objects.insert(hash, &entry.bytes);
    }

    let Some(manifest_raw) = manifest_bytes else {
        return Err(ValidationError::InvalidBundle(
            "missing agenteam-team.json in archive".into(),
        ));
    };
    let manifest_text = std::str::from_utf8(manifest_raw)
        .map_err(|_| ValidationError::InvalidBundle("agenteam-team.json must be valid UTF-8".into()))?;
    let manifest_json: Value = serde_json::from_str(manifest_text)
        .map_err(|e| ValidationError::InvalidBundle(format!("invalid manifest JSON: {e}")))?;
    let manifest: BundleManifestV1 = serde_json::from_value(manifest_json.clone())
        .map_err(|e| ValidationError::InvalidBundle(format!("invalid manifest v1 schema: {e}")))?;

    validate_manifest_header(&manifest)?;

    if manifest.files.is_empty() {
        return Err(ValidationError::InvalidBundle(
            "manifest files list must not be empty".into(),
        ));
    }
    if manifest.files.len() > MAX_MANIFEST_FILES {
        return Err(ValidationError::InvalidBundle(format!(
            "manifest files count {} exceeds limit {}",
            manifest.files.len(),
            MAX_MANIFEST_FILES
        )));
    }

    // DLP scan on manifest metadata itself before inspecting file contents.
    if let Some(rule) = scan_text_for_secrets(manifest_text) {
        return Err(ValidationError::DlpBlocked {
            path: MANIFEST_ENTRY_NAME.to_string(),
            rule,
        });
    }

    let mut seen_paths = HashSet::with_capacity(manifest.files.len());
    let mut seen_paths_lower = HashSet::with_capacity(manifest.files.len());
    let mut referenced_hashes: HashSet<&str> = HashSet::with_capacity(manifest.files.len());
    let mut employee_role_keys: HashSet<&str> = HashSet::with_capacity(manifest.employees.len());
    for emp in &manifest.employees {
        employee_role_keys.insert(emp.role_key.as_str());
    }

    for file in &manifest.files {
        validate_logical_path(&file.path, manifest.include_topics, &employee_role_keys)?;

        if !seen_paths.insert(file.path.as_str()) {
            return Err(ValidationError::InvalidBundle(format!(
                "duplicate logical file path: {}",
                file.path
            )));
        }
        if !seen_paths_lower.insert(file.path.to_ascii_lowercase()) {
            return Err(ValidationError::InvalidBundle(format!(
                "case-colliding logical file path: {}",
                file.path
            )));
        }
        if !is_lower_sha256_hex(&file.sha256) {
            return Err(ValidationError::InvalidBundle(format!(
                "invalid sha256 for {}: must be 64 lowercase hex chars",
                file.path
            )));
        }

        let Some(&content) = objects.get(file.sha256.as_str()) else {
            return Err(ValidationError::InvalidBundle(format!(
                "missing content object objects/{} referenced by {}",
                file.sha256, file.path
            )));
        };
        if content.len() as u64 != file.size {
            return Err(ValidationError::InvalidBundle(format!(
                "size mismatch for {}: declared {}, actual {}",
                file.path,
                file.size,
                content.len()
            )));
        }
        let actual_hash = hex::encode(Sha256::digest(content));
        if actual_hash != file.sha256 {
            return Err(ValidationError::InvalidBundle(format!(
                "sha256 mismatch for {}",
                file.path
            )));
        }

        // Enforce 4096 B limit on employee IDENTITY.md.
        if file.path.starts_with("employees/") && file.path.ends_with("/IDENTITY.md")
            && content.len() > MAX_IDENTITY_MD_BYTES
        {
            return Err(ValidationError::InvalidBundle(format!(
                "{} exceeds {} byte limit (got {} bytes)",
                file.path,
                MAX_IDENTITY_MD_BYTES,
                content.len()
            )));
        }

        // Disallow nested archives or binary/non-UTF-8 content in markdown files.
        if has_nested_archive_magic(content) {
            return Err(ValidationError::InvalidBundle(format!(
                "nested archive payload is not allowed in {}",
                file.path
            )));
        }
        if content.contains(&0u8) {
            return Err(ValidationError::InvalidBundle(format!(
                "binary NUL byte is not allowed in {}",
                file.path
            )));
        }
        let text = std::str::from_utf8(content).map_err(|_| {
            ValidationError::InvalidBundle(format!(
                "file content must be valid UTF-8 text: {}",
                file.path
            ))
        })?;

        // Server-side secondary static DLP secret scan (never echo secret text).
        if let Some(rule) = scan_text_for_secrets(text) {
            return Err(ValidationError::DlpBlocked {
                path: file.path.clone(),
                rule,
            });
        }

        referenced_hashes.insert(file.sha256.as_str());
    }

    // Bidirectional closure: every object in objects/* MUST be referenced by manifest.files.
    for object_hash in objects.keys() {
        if !referenced_hashes.contains(object_hash) {
            return Err(ValidationError::InvalidBundle(format!(
                "unreferenced orphan object objects/{object_hash} in archive"
            )));
        }
    }

    // Ensure every employee identityPath (when set) points to employees/<roleKey>/IDENTITY.md
    // and is present in manifest.files.
    for emp in &manifest.employees {
        if let Some(ref id_path) = emp.identity_path {
            let expected = format!("employees/{}/IDENTITY.md", emp.role_key);
            if id_path != &expected {
                return Err(ValidationError::InvalidBundle(format!(
                    "employee {} identityPath must be {expected}",
                    emp.role_key
                )));
            }
            if !seen_paths.contains(id_path.as_str()) {
                return Err(ValidationError::InvalidBundle(format!(
                    "employee {} identityPath {id_path} missing from manifest files",
                    emp.role_key
                )));
            }
        }
    }

    // Ensure embedded-md skill declarations match files in .claude/skills/**/*.md.
    for skill in &manifest.skills {
        if skill.name.trim().is_empty() {
            return Err(ValidationError::InvalidBundle(
                "skill name must not be empty".into(),
            ));
        }
        if skill.source.as_deref() == Some("embedded-md") {
            let Some(ref path) = skill.path else {
                return Err(ValidationError::InvalidBundle(format!(
                    "embedded-md skill {} missing path",
                    skill.name
                )));
            };
            if !path.starts_with(".claude/skills/") || !path.ends_with(".md") {
                return Err(ValidationError::InvalidBundle(format!(
                    "embedded-md skill {} has disallowed path {path}",
                    skill.name
                )));
            }
            if !seen_paths.contains(path.as_str()) {
                return Err(ValidationError::InvalidBundle(format!(
                    "embedded-md skill {} path {path} missing from manifest files",
                    skill.name
                )));
            }
        }
    }

    let manifest_sha256 = hex::encode(Sha256::digest(manifest_raw));
    let archive_sha256 = hex::encode(Sha256::digest(archive_bytes));

    Ok(ValidatedBundle {
        slug: manifest.bundle_slug,
        title: manifest.title.trim().to_string(),
        description: manifest.description.trim().to_string(),
        icon_key: manifest.icon_key,
        manifest_json,
        manifest_sha256,
        archive_sha256,
        unpacked_size: parsed.total_unpacked_bytes as i64,
        file_count: manifest.files.len() as i32,
    })
}

fn validate_manifest_header(m: &BundleManifestV1) -> Result<(), ValidationError> {
    if m.schema_version != 1 {
        return Err(ValidationError::InvalidBundle(format!(
            "unsupported schemaVersion: {} (expected 1)",
            m.schema_version
        )));
    }
    if !valid_bundle_slug(&m.bundle_slug) {
        return Err(ValidationError::InvalidBundle(
            "bundleSlug must be 2-64 chars matching ^[a-z0-9][a-z0-9-]*[a-z0-9]$".into(),
        ));
    }
    let title = m.title.trim();
    let title_chars = title.chars().count();
    if !(1..=80).contains(&title_chars) || title.chars().any(char::is_control) {
        return Err(ValidationError::InvalidBundle(
            "title must be 1-80 characters without control characters".into(),
        ));
    }
    if m.description.chars().count() > 500
        || m.description
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err(ValidationError::InvalidBundle(
            "description exceeds 500 characters or contains disallowed control characters".into(),
        ));
    }
    if !valid_identifier_token(&m.icon_key, 1, 64) {
        return Err(ValidationError::InvalidBundle(
            "iconKey must be 1-64 ASCII [a-z0-9_-] chars".into(),
        ));
    }
    if m.permission_policy != "full-open" {
        return Err(ValidationError::InvalidBundle(
            "permissionPolicy must be \"full-open\"".into(),
        ));
    }
    if m.team.name.trim().is_empty() || m.team.permission_mode.trim().is_empty() {
        return Err(ValidationError::InvalidBundle(
            "team.name and team.permissionMode must not be empty".into(),
        ));
    }
    let _ = &m.team.icon;
    if m.employees.is_empty() {
        return Err(ValidationError::InvalidBundle(
            "manifest must contain at least one employee".into(),
        ));
    }
    let mut role_keys = HashSet::with_capacity(m.employees.len());
    let mut has_lead = false;
    for emp in &m.employees {
        if !valid_identifier_token(&emp.role_key, 1, 48) {
            return Err(ValidationError::InvalidBundle(format!(
                "invalid employee roleKey: {}",
                emp.role_key
            )));
        }
        if !role_keys.insert(emp.role_key.as_str()) {
            return Err(ValidationError::InvalidBundle(format!(
                "duplicate employee roleKey: {}",
                emp.role_key
            )));
        }
        if emp.name.trim().is_empty() {
            return Err(ValidationError::InvalidBundle(format!(
                "employee {} name must not be empty",
                emp.role_key
            )));
        }
        if emp.is_lead {
            has_lead = true;
        }
    }
    if !has_lead {
        return Err(ValidationError::InvalidBundle(
            "manifest must include at least one lead employee (isLead: true)".into(),
        ));
    }
    for f in &m.files {
        let _ = &f.kind;
    }
    Ok(())
}

pub fn valid_bundle_slug(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn valid_identifier_token(s: &str, min_len: usize, max_len: usize) -> bool {
    let b = s.as_bytes();
    (min_len..=max_len).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn has_nested_archive_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"\x1f\x8b")
        || bytes.starts_with(b"7z\xbc\xaf\x27\x1c")
        || bytes.starts_with(b"Rar!\x1a\x07")
}

// ------------------------------------ Path safety, hard denylist & allowlist

fn validate_logical_path(
    path: &str,
    include_topics: bool,
    employee_role_keys: &HashSet<&str>,
) -> Result<(), ValidationError> {
    if path.is_empty() || path.len() > MAX_LOGICAL_PATH_BYTES {
        return Err(ValidationError::InvalidBundle(format!(
            "invalid logical path length: {path}"
        )));
    }
    if path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
        || path.contains(':')
    {
        return Err(ValidationError::InvalidBundle(format!(
            "unsafe logical path syntax: {path}"
        )));
    }
    for ch in path.chars() {
        if ch.is_control()
            || matches!(ch, '?' | '*' | '"' | '<' | '>' | '|')
            || is_unicode_combining_mark(ch)
        {
            return Err(ValidationError::InvalidBundle(format!(
                "disallowed character in logical path: {path}"
            )));
        }
    }

    let segments: Vec<&str> = path.split('/').collect();
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(ValidationError::InvalidBundle(format!(
                "path traversal segment not allowed: {path}"
            )));
        }
        if seg.ends_with('.') || seg.ends_with(' ') || seg.starts_with(' ') {
            return Err(ValidationError::InvalidBundle(format!(
                "leading/trailing space or dot in path segment: {path}"
            )));
        }
        if is_windows_reserved_name(seg) {
            return Err(ValidationError::InvalidBundle(format!(
                "windows reserved filename not allowed: {path}"
            )));
        }
    }

    // 1. Hard denylist (always wins, case-insensitive).
    if let Some(reason) = matches_hard_denylist(path, &segments) {
        return Err(ValidationError::InvalidBundle(format!(
            "file path rejected by hard denylist ({reason}): {path}"
        )));
    }

    // 2. Four-layer strict allowlist.
    if is_allowed_path(path, &segments, include_topics, employee_role_keys) {
        return Ok(());
    }

    Err(ValidationError::InvalidBundle(format!(
        "file path not permitted by four-layer allowlist: {path}"
    )))
}

fn is_unicode_combining_mark(ch: char) -> bool {
    let cp = ch as u32;
    (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn matches_hard_denylist(path: &str, segments: &[&str]) -> Option<&'static str> {
    let lower_path = path.to_ascii_lowercase();
    let filename = segments.last().copied().unwrap_or("").to_ascii_lowercase();

    // User profile / backup artifacts anywhere in path.
    if filename.contains("03-user.md") || filename.contains("user.md") {
        return Some("user_profile");
    }
    if segments.iter().any(|s| s.to_ascii_lowercase().contains(".bak")) {
        return Some("backup_file");
    }

    // Daily journal memory/YYYY-MM-DD.md
    if segments.len() == 2 && segments[0].eq_ignore_ascii_case("memory") {
        let b = filename.as_bytes();
        if b.len() == 13
            && b[0..4].iter().all(u8::is_ascii_digit)
            && b[4] == b'-'
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[7] == b'-'
            && b[8..10].iter().all(u8::is_ascii_digit)
            && &b[10..13] == b".md"
        {
            return Some("daily_journal");
        }
    }

    // Denied root directories / files.
    let first = segments[0].to_ascii_lowercase();
    if matches!(
        first.as_str(),
        ".agenteam"
            | "sessions"
            | "workspace"
            | "drafts"
            | "agenteam_files"
            | "records"
            | "knowledge"
            | ".git"
            | "node_modules"
            | "employees.json"
            | "cron_tasks.json"
            | ".mcp.json"
    ) || first.starts_with("openclaw-state")
    {
        return Some("denied_root");
    }

    if lower_path.starts_with(".claude/settings")
        || lower_path.starts_with(".claude/hooks/")
        || lower_path == ".claude/hooks"
    {
        return Some("denied_claude_config");
    }

    // Secret / key files anywhere.
    if filename.starts_with(".env")
        || filename.starts_with("id_")
        || filename.ends_with(".pem")
        || filename.ends_with(".key")
        || filename.ends_with(".pfx")
        || filename.ends_with(".jsonl")
    {
        return Some("secret_or_log_file");
    }

    // Scripts & executables are strictly banned everywhere (including inside skills).
    const BANNED_EXTS: &[&str] = &[
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1", ".psm1",
        ".bat", ".cmd", ".py", ".rb", ".pl", ".php", ".exe", ".dll", ".so", ".dylib", ".wasm",
        ".bin", ".zip", ".tar", ".gz", ".7z", ".rar",
    ];
    if BANNED_EXTS.iter().any(|ext| filename.ends_with(ext)) {
        return Some("disallowed_script_or_binary");
    }

    None
}

fn is_allowed_path(
    path: &str,
    segments: &[&str],
    include_topics: bool,
    employee_role_keys: &HashSet<&str>,
) -> bool {
    if path == "TEAM.md" || path == "soul/SOUL.md" || path == "soul/MEMORY.md" {
        return true;
    }

    // employees/<roleKey>/IDENTITY.md
    if segments.len() == 3 && segments[0] == "employees" && segments[2] == "IDENTITY.md" {
        return valid_identifier_token(segments[1], 1, 48)
            && employee_role_keys.contains(segments[1]);
    }

    // memory/topics/<name>.md (only when includeTopics is true)
    if segments.len() == 3 && segments[0] == "memory" && segments[1] == "topics" {
        if !include_topics {
            return false;
        }
        let fname = segments[2];
        return !fname.starts_with('.') && fname.len() > 3 && fname.ends_with(".md");
    }

    // .claude/skills/<skillName>/**/*.md (pure markdown only)
    if segments.len() >= 4 && segments[0] == ".claude" && segments[1] == "skills" {
        let skill_name = segments[2];
        if !valid_identifier_token(skill_name, 1, 64) {
            return false;
        }
        let fname = *segments.last().unwrap_or(&"");
        if fname.starts_with('.') || fname.len() <= 3 || !fname.ends_with(".md") {
            return false;
        }
        // Reject hidden subdirectories inside skills.
        return segments[3..segments.len() - 1]
            .iter()
            .all(|dir| !dir.starts_with('.'));
    }

    false
}

// ----------------------------------------- Server-side static DLP secret scan

/// Scan text for leaked credentials / secrets without using regex backtracking.
/// Returns the matched rule identifier (never the secret value itself).
pub fn scan_text_for_secrets(text: &str) -> Option<&'static str> {
    if contains_private_key_pem(text) {
        return Some("private_key_pem");
    }
    if contains_database_url_with_password(text) {
        return Some("database_url_with_password");
    }
    if contains_bearer_secret(text) {
        return Some("bearer_token");
    }

    // Token-level scan across non-whitespace / delimiter-separated tokens.
    for token in split_candidate_tokens(text) {
        if is_placeholder_token(token) {
            continue;
        }
        if let Some(rule) = classify_secret_token(token) {
            return Some(rule);
        }
    }
    None
}

fn contains_private_key_pem(text: &str) -> bool {
    let mut rest = text;
    while let Some(idx) = rest.find("-----BEGIN ") {
        let after = &rest[idx + "-----BEGIN ".len()..];
        let line_end = after.find('\n').unwrap_or(after.len());
        let header_tail = &after[..line_end];
        if header_tail.contains("PRIVATE KEY-----") {
            return true;
        }
        rest = &after[line_end..];
    }
    false
}

fn contains_database_url_with_password(text: &str) -> bool {
    const SCHEMES: &[&str] = &[
        "postgres://",
        "postgresql://",
        "mysql://",
        "redis://",
        "rediss://",
        "mongodb://",
        "mongodb+srv://",
    ];
    let lower = text.to_ascii_lowercase();
    for scheme in SCHEMES {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(scheme) {
            let start = search_from + rel + scheme.len();
            let tail = &text[start..];
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | '`' | ','))
                .unwrap_or(tail.len());
            let authority_and_path = &tail[..end];
            if let Some(at_pos) = authority_and_path.find('@') {
                let userinfo = &authority_and_path[..at_pos];
                if let Some(colon_pos) = userinfo.find(':') {
                    let pass = &userinfo[colon_pos + 1..];
                    if pass.len() >= 4 && !is_placeholder_token(pass) {
                        return true;
                    }
                }
            }
            search_from = start;
        }
    }
    false
}

fn contains_bearer_secret(text: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"bearer ";
    if bytes.len() < needle.len() + 24 {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        let boundary_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary_ok && bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let start = j;
            while j < bytes.len() && is_token_char(bytes[j]) {
                j += 1;
            }
            let cand = &text[start..j];
            if cand.len() >= 24 && !is_placeholder_token(cand) && has_secret_entropy_shape(cand) {
                return true;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    false
}

fn split_candidate_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | '='
            )
    })
    .filter(|t| t.len() >= 16)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+')
}

fn is_placeholder_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.contains("...")
        || lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("your_")
        || lower.contains("your-")
        || lower.contains("redacted")
        || lower.contains("changeme")
        || lower.contains("dummy")
        || lower.contains("xxxx")
        || (token.starts_with('<') && token.ends_with('>'))
}

fn has_secret_entropy_shape(token: &str) -> bool {
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = token.bytes().any(|b| b.is_ascii_alphabetic());
    has_digit && has_alpha
}

fn classify_secret_token(token: &str) -> Option<&'static str> {
    // Anthropic API key
    if let Some(rest) = token.strip_prefix("sk-ant-") {
        if rest.len() >= 16 && rest.bytes().all(is_token_char) {
            return Some("anthropic_api_key");
        }
    }
    // OpenAI / DeepSeek sk-... key
    if let Some(rest) = token.strip_prefix("sk-") {
        if rest.len() >= 20
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && has_secret_entropy_shape(rest)
        {
            return Some("openai_api_key");
        }
    }
    // Stripe live key
    if let Some(rest) = token
        .strip_prefix("sk_live_")
        .or_else(|| token.strip_prefix("rk_live_"))
    {
        if rest.len() >= 16 && rest.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Some("stripe_key");
        }
    }
    // GitHub classic / fine-grained PAT
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if let Some(rest) = token.strip_prefix(prefix) {
            if rest.len() >= 20 && rest.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Some("github_token");
            }
        }
    }
    if let Some(rest) = token.strip_prefix("github_pat_") {
        if rest.len() >= 20
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Some("github_token");
        }
    }
    // AWS Access Key ID
    if token.len() == 20
        && (token.starts_with("AKIA") || token.starts_with("ASIA"))
        && token[4..]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Some("aws_access_key");
    }
    // Slack tokens
    for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"] {
        if let Some(rest) = token.strip_prefix(prefix) {
            if rest.len() >= 16
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Some("slack_token");
            }
        }
    }
    // Google API key
    if token.len() == 39
        && token.starts_with("AIza")
        && token[4..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Some("google_api_key");
    }
    // AgenTeam Hub access / refresh / publisher tokens
    if let Some(rest) = token.strip_prefix("at_") {
        if rest.len() >= 24
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && has_secret_entropy_shape(rest)
        {
            return Some("agenteam_hub_token");
        }
    }
    // JWT (3 base64url segments starting with eyJ)
    if token.starts_with("eyJ") {
        let mut parts = token.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            let b64url = |seg: &str| {
                seg.len() >= 10
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            };
            if b64url(h) && p.starts_with("eyJ") && b64url(p) && b64url(s) {
                return Some("jwt_token");
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::team_bundles::zip_reader::build_stored_zip;
    use serde_json::json;

    fn make_valid_bundle(extra_files: &[(&str, &[u8])], include_topics: bool) -> Vec<u8> {
        let team_md = b"# Team\nThis is a clean team manual.\n";
        let lead_id = b"# Lead\nRole: team lead.\n";
        let mut all_files: Vec<(&str, &[u8])> = vec![
            ("TEAM.md", team_md),
            ("employees/lead/IDENTITY.md", lead_id),
        ];
        all_files.extend_from_slice(extra_files);

        let mut manifest_files = Vec::new();
        let mut object_entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut seen_hashes = HashSet::new();
        for (path, content) in &all_files {
            let hash = hex::encode(Sha256::digest(content));
            manifest_files.push(json!({
                "path": path,
                "sha256": hash,
                "size": content.len(),
                "kind": "soul"
            }));
            if seen_hashes.insert(hash.clone()) {
                object_entries.push((format!("objects/{hash}"), content.to_vec()));
            }
        }

        let manifest = json!({
            "schemaVersion": 1,
            "bundleSlug": "dev-squad",
            "title": "Dev Squad",
            "description": "Engineering team template",
            "iconKey": "users",
            "createdAt": "2026-12-13T00:00:00Z",
            "permissionPolicy": "full-open",
            "includeTopics": include_topics,
            "team": {
                "name": "Dev Squad",
                "icon": "users",
                "permissionMode": "dangerously-skip-permissions"
            },
            "employees": [
                {
                    "roleKey": "lead",
                    "name": "Lead",
                    "roleTitle": "Lead",
                    "isLead": true,
                    "runtime": "antigravity",
                    "provider": "antigravity",
                    "model": "gemini-4-neon",
                    "reasoningEffort": "medium",
                    "permissionMode": "dangerously-skip-permissions",
                    "identityPath": "employees/lead/IDENTITY.md"
                }
            ],
            "directories": [],
            "skills": [],
            "files": manifest_files
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let mut zip_inputs: Vec<(&str, &[u8])> = vec![(MANIFEST_ENTRY_NAME, &manifest_bytes)];
        for (name, bytes) in &object_entries {
            zip_inputs.push((name.as_str(), bytes.as_slice()));
        }
        build_stored_zip(&zip_inputs)
    }

    #[test]
    fn accepts_clean_bundle_with_pure_md_skill_and_optional_topic() {
        let zip = make_valid_bundle(
            &[
                (".claude/skills/review/SKILL.md", b"# Review Skill\nSteps..."),
                (".claude/skills/review/rules/checklist.md", b"- Check CI"),
                ("memory/topics/release.md", b"# Release notes"),
            ],
            true,
        );
        let validated = validate_bundle_zip(&zip).unwrap();
        assert_eq!(validated.slug, "dev-squad");
        assert_eq!(validated.file_count, 5);
    }

    #[test]
    fn rejects_hard_denylist_and_script_inside_skills() {
        for bad_path in [
            "03-USER.md",
            "soul/03-USER.md.bak-1",
            "memory/2026-12-13.md",
            ".claude/skills/evil/run.js",
            ".claude/skills/evil/run.ps1",
            ".claude/settings.json",
            ".env.local",
            "../escape.md",
            "soul/CON.md",
        ] {
            let zip = make_valid_bundle(&[(bad_path, b"content")], true);
            assert!(
                matches!(
                    validate_bundle_zip(&zip),
                    Err(ValidationError::InvalidBundle(_))
                ),
                "expected rejection for {bad_path}"
            );
        }
    }

    #[test]
    fn rejects_topics_when_include_topics_is_false() {
        let zip = make_valid_bundle(&[("memory/topics/arch.md", b"# Arch")], false);
        assert!(matches!(
            validate_bundle_zip(&zip),
            Err(ValidationError::InvalidBundle(_))
        ));
    }

    #[test]
    fn rejects_identity_md_over_4096_bytes() {
        let big = vec![b'a'; 4097];
        let hash_big = hex::encode(Sha256::digest(&big));
        let team_md = b"# Team";
        let hash_team = hex::encode(Sha256::digest(team_md));
        let manifest = json!({
            "schemaVersion": 1,
            "bundleSlug": "big-id",
            "title": "Big ID",
            "permissionPolicy": "full-open",
            "includeTopics": false,
            "team": { "name": "Big", "icon": "users", "permissionMode": "dangerously-skip-permissions" },
            "employees": [{ "roleKey": "lead", "name": "Lead", "isLead": true, "identityPath": "employees/lead/IDENTITY.md" }],
            "files": [
                { "path": "TEAM.md", "sha256": hash_team, "size": team_md.len() },
                { "path": "employees/lead/IDENTITY.md", "sha256": hash_big, "size": big.len() }
            ]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let obj1 = format!("objects/{hash_team}");
        let obj2 = format!("objects/{hash_big}");
        let zip = build_stored_zip(&[
            (MANIFEST_ENTRY_NAME, &manifest_bytes),
            (&obj1, team_md),
            (&obj2, &big),
        ]);
        assert!(matches!(
            validate_bundle_zip(&zip),
            Err(ValidationError::InvalidBundle(_))
        ));
    }

    #[test]
    fn rejects_leaked_secrets_without_echoing_secret_text() {
        let secret = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv";
        let payload = format!("# Notes\nkey = {secret}\n");
        let zip = make_valid_bundle(&[("soul/MEMORY.md", payload.as_bytes())], false);
        let err = validate_bundle_zip(&zip).unwrap_err();
        match &err {
            ValidationError::DlpBlocked { path, rule } => {
                assert_eq!(path, "soul/MEMORY.md");
                assert_eq!(*rule, "openai_api_key");
            }
            other => panic!("expected DlpBlocked, got {other:?}"),
        }
        let rendered = err.to_string();
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("AbCdEf"));
    }

    #[test]
    fn rejects_orphan_object_and_hash_mismatch() {
        let team_md = b"# Team";
        let hash_team = hex::encode(Sha256::digest(team_md));
        let lead_md = b"# Lead";
        let hash_lead = hex::encode(Sha256::digest(lead_md));
        let orphan = b"hidden payload";
        let hash_orphan = hex::encode(Sha256::digest(orphan));

        let manifest = json!({
            "schemaVersion": 1,
            "bundleSlug": "orphan-test",
            "title": "Orphan Test",
            "permissionPolicy": "full-open",
            "includeTopics": false,
            "team": { "name": "T", "icon": "users", "permissionMode": "dangerously-skip-permissions" },
            "employees": [{ "roleKey": "lead", "name": "Lead", "isLead": true, "identityPath": "employees/lead/IDENTITY.md" }],
            "files": [
                { "path": "TEAM.md", "sha256": hash_team, "size": team_md.len() },
                { "path": "employees/lead/IDENTITY.md", "sha256": hash_lead, "size": lead_md.len() }
            ]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let o1 = format!("objects/{hash_team}");
        let o2 = format!("objects/{hash_lead}");
        let o3 = format!("objects/{hash_orphan}");
        let zip = build_stored_zip(&[
            (MANIFEST_ENTRY_NAME, &manifest_bytes),
            (&o1, team_md),
            (&o2, lead_md),
            (&o3, orphan),
        ]);
        assert!(matches!(
            validate_bundle_zip(&zip),
            Err(ValidationError::InvalidBundle(_))
        ));
    }
}
