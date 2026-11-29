#![forbid(unsafe_code)]

//! Streaming secret scrubber with sliding-window overlap, `.devtape.toml` custom rules,
//! and deterministic structural redaction.

use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const RULESET_VERSION: &str = "dtp-scrub-0.1";
pub const CONFIG_FILE_NAME: &str = ".devtape.toml";
const DEFAULT_OVERLAP_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRule {
    pub kind: String,
    pub pattern: String,
}

pub const DEFAULT_ENTROPY_MIN_LEN: usize = 24;
pub const DEFAULT_ENTROPY_THRESHOLD: f64 = 4.2;

#[derive(Debug, Clone, PartialEq)]
pub struct EntropyConfig {
    pub enabled: bool,
    pub min_len: usize,
    pub threshold: f64,
}

impl Default for EntropyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_len: DEFAULT_ENTROPY_MIN_LEN,
            threshold: DEFAULT_ENTROPY_THRESHOLD,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScrubConfig {
    pub rules: Vec<CustomRule>,
    pub entropy: EntropyConfig,
}

#[derive(Debug, Error)]
pub enum ScrubConfigError {
    #[error("I/O error reading scrub config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid .devtape.toml at line {line}: {message}")]
    Parse { line: usize, message: String },
    #[error("invalid custom redaction kind '{0}' (expected 1..=32 ASCII [A-Z0-9_] starting with a letter)")]
    InvalidKind(String),
    #[error("invalid regex for custom redaction kind '{kind}': {source}")]
    InvalidRegex {
        kind: String,
        #[source]
        source: regex::Error,
    },
}

fn normalize_kind(raw: &str) -> Result<String, ScrubConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(ScrubConfigError::InvalidKind(raw.to_string()));
    }
    let upper = trimmed.to_ascii_uppercase();
    let mut bytes = upper.bytes();
    let Some(first) = bytes.next() else {
        return Err(ScrubConfigError::InvalidKind(raw.to_string()));
    };
    if !first.is_ascii_uppercase()
        || !bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ScrubConfigError::InvalidKind(raw.to_string()));
    }
    Ok(upper)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string(raw: &str, line: usize) -> Result<String, ScrubConfigError> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        if inner.contains('\'') {
            return Err(ScrubConfigError::Parse {
                line,
                message: "unexpected single quote inside literal string".into(),
            });
        }
        return Ok(inner.to_string());
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch != '\\' {
                if ch == '"' {
                    return Err(ScrubConfigError::Parse {
                        line,
                        message: "unescaped quote inside basic string".into(),
                    });
                }
                out.push(ch);
                continue;
            }
            let Some(esc) = chars.next() else {
                return Err(ScrubConfigError::Parse {
                    line,
                    message: "trailing backslash in string".into(),
                });
            };
            match esc {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    return Err(ScrubConfigError::Parse {
                        line,
                        message: format!(
                            "unsupported escape '\\{other}' (use literal '...' strings for raw regexes)"
                        ),
                    });
                }
            }
        }
        return Ok(out);
    }
    Err(ScrubConfigError::Parse {
        line,
        message: "expected quoted string value".into(),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Redact,
    Entropy,
}

fn parse_toml_bool(raw: &str, line: usize) -> Result<bool, ScrubConfigError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(ScrubConfigError::Parse {
            line,
            message: format!("expected boolean 'true' or 'false', found '{other}'"),
        }),
    }
}

fn parse_toml_usize(raw: &str, line: usize) -> Result<usize, ScrubConfigError> {
    raw.trim()
        .parse::<usize>()
        .map_err(|_| ScrubConfigError::Parse {
            line,
            message: format!("expected positive integer, found '{}'", raw.trim()),
        })
}

fn parse_toml_f64(raw: &str, line: usize) -> Result<f64, ScrubConfigError> {
    let val = raw
        .trim()
        .parse::<f64>()
        .map_err(|_| ScrubConfigError::Parse {
            line,
            message: format!("expected floating-point number, found '{}'", raw.trim()),
        })?;
    if !val.is_finite() || !(0.5..=8.0).contains(&val) {
        return Err(ScrubConfigError::Parse {
            line,
            message: "entropy 'threshold' must be between 0.5 and 8.0".into(),
        });
    }
    Ok(val)
}

impl ScrubConfig {
    /// Parses `.devtape.toml` containing optional `[entropy]` and zero or more `[[redact]]` rule tables.
    pub fn parse_toml(src: &str) -> Result<Self, ScrubConfigError> {
        let mut rules = Vec::new();
        let mut entropy = EntropyConfig::default();
        let mut seen_entropy = false;
        let mut section = Section::None;
        let mut current_kind: Option<(usize, String)> = None;
        let mut current_pattern: Option<(usize, String)> = None;

        let flush_entry = |rules: &mut Vec<CustomRule>,
                           section: Section,
                           kind: Option<(usize, String)>,
                           pattern: Option<(usize, String)>,
                           line: usize|
         -> Result<(), ScrubConfigError> {
            if section != Section::Redact {
                return Ok(());
            }
            let Some((_, raw_kind)) = kind else {
                return Err(ScrubConfigError::Parse {
                    line,
                    message: "[[redact]] table is missing 'kind'".into(),
                });
            };
            let Some((pat_line, raw_pattern)) = pattern else {
                return Err(ScrubConfigError::Parse {
                    line,
                    message: "[[redact]] table is missing 'pattern'".into(),
                });
            };
            if raw_pattern.is_empty() {
                return Err(ScrubConfigError::Parse {
                    line: pat_line,
                    message: "custom redaction 'pattern' cannot be empty".into(),
                });
            }
            let kind = normalize_kind(&raw_kind)?;
            Regex::new(&raw_pattern).map_err(|source| ScrubConfigError::InvalidRegex {
                kind: kind.clone(),
                source,
            })?;
            rules.push(CustomRule {
                kind,
                pattern: raw_pattern,
            });
            Ok(())
        };

        for (idx, raw_line) in src.lines().enumerate() {
            let line_no = idx + 1;
            let cleaned = strip_toml_comment(raw_line).trim();
            if cleaned.is_empty() {
                continue;
            }
            if cleaned.starts_with('[') {
                flush_entry(
                    &mut rules,
                    section,
                    current_kind.take(),
                    current_pattern.take(),
                    line_no,
                )?;
                if cleaned == "[[redact]]" {
                    section = Section::Redact;
                    continue;
                }
                if cleaned == "[entropy]" {
                    if seen_entropy {
                        return Err(ScrubConfigError::Parse {
                            line: line_no,
                            message: "duplicate [entropy] table".into(),
                        });
                    }
                    seen_entropy = true;
                    section = Section::Entropy;
                    continue;
                }
                return Err(ScrubConfigError::Parse {
                    line: line_no,
                    message: format!(
                        "unsupported table header '{cleaned}' (expected [[redact]] or [entropy])"
                    ),
                });
            }
            if section == Section::None {
                return Err(ScrubConfigError::Parse {
                    line: line_no,
                    message: "key-value pairs must appear under a [[redact]] or [entropy] header"
                        .into(),
                });
            }
            let Some((key, value)) = cleaned.split_once('=') else {
                return Err(ScrubConfigError::Parse {
                    line: line_no,
                    message: "expected 'key = value'".into(),
                });
            };
            match (section, key.trim()) {
                (Section::Redact, "kind") => {
                    if current_kind.is_some() {
                        return Err(ScrubConfigError::Parse {
                            line: line_no,
                            message: "duplicate 'kind' in [[redact]] table".into(),
                        });
                    }
                    current_kind = Some((line_no, parse_toml_string(value, line_no)?));
                }
                (Section::Redact, "pattern") => {
                    if current_pattern.is_some() {
                        return Err(ScrubConfigError::Parse {
                            line: line_no,
                            message: "duplicate 'pattern' in [[redact]] table".into(),
                        });
                    }
                    current_pattern = Some((line_no, parse_toml_string(value, line_no)?));
                }
                (Section::Redact, other) => {
                    return Err(ScrubConfigError::Parse {
                        line: line_no,
                        message: format!(
                            "unknown key '{other}' in [[redact]] table (expected 'kind' or 'pattern')"
                        ),
                    });
                }
                (Section::Entropy, "enabled") => {
                    entropy.enabled = parse_toml_bool(value, line_no)?;
                }
                (Section::Entropy, "min_len") => {
                    let min_len = parse_toml_usize(value, line_no)?;
                    if !(8..=512).contains(&min_len) {
                        return Err(ScrubConfigError::Parse {
                            line: line_no,
                            message: "entropy 'min_len' must be between 8 and 512".into(),
                        });
                    }
                    entropy.min_len = min_len;
                }
                (Section::Entropy, "threshold") => {
                    entropy.threshold = parse_toml_f64(value, line_no)?;
                }
                (Section::Entropy, other) => {
                    return Err(ScrubConfigError::Parse {
                        line: line_no,
                        message: format!(
                            "unknown key '{other}' in [entropy] table (expected 'enabled', 'min_len', or 'threshold')"
                        ),
                    });
                }
                (Section::None, _) => unreachable!(),
            }
        }

        flush_entry(
            &mut rules,
            section,
            current_kind,
            current_pattern,
            src.lines().count().max(1),
        )?;
        Ok(Self { rules, entropy })
    }

    pub fn is_custom_active(&self) -> bool {
        !self.rules.is_empty() || self.entropy.enabled
    }

    pub fn from_path(path: &Path) -> Result<Self, ScrubConfigError> {
        let content = fs::read_to_string(path)?;
        Self::parse_toml(&content)
    }

    /// Discovers `.devtape.toml` in `start_dir` or its ancestors (stopping at a `.git` boundary).
    pub fn discover(start_dir: &Path) -> Result<Option<(PathBuf, Self)>, ScrubConfigError> {
        for ancestor in start_dir.ancestors() {
            let candidate = ancestor.join(CONFIG_FILE_NAME);
            if candidate.is_file() {
                let parsed = Self::from_path(&candidate)?;
                return Ok(Some((candidate, parsed)));
            }
            if ancestor.join(".git").exists() {
                break;
            }
        }
        Ok(None)
    }
}

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`).
pub fn shannon_entropy(input: &str) -> f64 {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Computes the deterministic `RedactionAttestation.ruleset_version` string for custom rules.
pub fn compute_ruleset_version(custom: &[CustomRule]) -> String {
    compute_config_ruleset_version(&ScrubConfig {
        rules: custom.to_vec(),
        entropy: EntropyConfig::default(),
    })
}

/// Computes the deterministic `RedactionAttestation.ruleset_version` string for a full `ScrubConfig`.
pub fn compute_config_ruleset_version(config: &ScrubConfig) -> String {
    if !config.is_custom_active() {
        return RULESET_VERSION.to_string();
    }
    let mut hasher = blake3::Hasher::new();
    for rule in &config.rules {
        let normalized = normalize_kind(&rule.kind).unwrap_or_else(|_| rule.kind.clone());
        hasher.update(normalized.as_bytes());
        hasher.update(&[0]);
        hasher.update(rule.pattern.as_bytes());
        hasher.update(b"\n");
    }
    if config.entropy.enabled {
        let spec = format!(
            "entropy\0{}\0{:.4}\n",
            config.entropy.min_len, config.entropy.threshold
        );
        hasher.update(spec.as_bytes());
    }
    let hex = hasher.finalize().to_hex();
    format!("{RULESET_VERSION}+custom:{}", &hex[..6])
}

struct Rule {
    kind: String,
    regex: Regex,
}

pub struct Scrubber {
    rules: Vec<Rule>,
    env_assignment_regex: Regex,
    entropy: EntropyConfig,
    entropy_token_regex: Regex,
    ruleset_version: String,
    redacted_count: u64,
}

impl Default for Scrubber {
    fn default() -> Self {
        Self::new()
    }
}

fn short_digest(secret: &str) -> String {
    let digest = blake3::hash(secret.as_bytes()).to_hex();
    digest[..6].to_string()
}

fn is_entropy_secret_candidate(token: &str, min_len: usize, threshold: f64) -> bool {
    if token.len() < min_len {
        return false;
    }
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    for b in token.bytes() {
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        }
    }
    if !(has_upper && has_lower && has_digit) {
        return false;
    }
    shannon_entropy(token) >= threshold
}

impl Scrubber {
    pub fn new() -> Self {
        Self::with_config(&ScrubConfig::default()).expect("valid built-in scrubber rules")
    }

    pub fn with_custom_rules(custom: &[CustomRule]) -> Result<Self, ScrubConfigError> {
        Self::with_config(&ScrubConfig {
            rules: custom.to_vec(),
            entropy: EntropyConfig::default(),
        })
    }

    pub fn with_config(config: &ScrubConfig) -> Result<Self, ScrubConfigError> {
        let defs: &[(&str, &str)] = &[
            (
                "PRIVATE_KEY",
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY-----",
            ),
            (
                "DB_URL",
                r#"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|clickhouse)://[^\s:@'"<>]+:[^\s@'"<>]+@[^\s'"<>]+"#,
            ),
            ("AWS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            (
                "GITHUB_TOKEN",
                // A terminal escape can end in a letter immediately before a token.
                r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})",
            ),
            ("GITLAB_TOKEN", r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
            ("SLACK_TOKEN", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
            ("ANTHROPIC_KEY", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
            (
                "STRIPE_KEY",
                r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
            ),
            ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
            ("API_KEY", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),
            ("BEARER", r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b"),
            (
                "JWT",
                r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
            ),
        ];

        let mut rules: Vec<Rule> = defs
            .iter()
            .map(|(kind, pat)| Rule {
                kind: (*kind).to_string(),
                regex: Regex::new(pat).expect("valid built-in scrubber regex"),
            })
            .collect();

        let mut normalized_custom = Vec::with_capacity(config.rules.len());
        for item in &config.rules {
            let kind = normalize_kind(&item.kind)?;
            let regex =
                Regex::new(&item.pattern).map_err(|source| ScrubConfigError::InvalidRegex {
                    kind: kind.clone(),
                    source,
                })?;
            normalized_custom.push(CustomRule {
                kind: kind.clone(),
                pattern: item.pattern.clone(),
            });
            rules.push(Rule { kind, regex });
        }

        let env_assignment_regex = Regex::new(
            r##"\b((?:[A-Z][A-Z0-9_]*_(?:PASSWORD|PASSWD|PWD|SECRET|PRIVATE_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|API_KEY|API_TOKEN|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_SECRET))|(?:PASSWORD|PASSWD|SECRET|PRIVATE_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|API_KEY|API_TOKEN|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_SECRET))(\s*=\s*)(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'|([^\s'"#;&|<>]{8,}))"##,
        )
        .expect("valid built-in env assignment regex");

        let entropy_token_regex =
            Regex::new(r"[A-Za-z0-9+/=_\-]{8,}").expect("valid built-in entropy token regex");

        let normalized_cfg = ScrubConfig {
            rules: normalized_custom,
            entropy: config.entropy.clone(),
        };

        Ok(Self {
            rules,
            env_assignment_regex,
            entropy: config.entropy.clone(),
            entropy_token_regex,
            ruleset_version: compute_config_ruleset_version(&normalized_cfg),
            redacted_count: 0,
        })
    }

    pub fn ruleset_version(&self) -> &str {
        &self.ruleset_version
    }

    pub fn redacted_count(&self) -> u64 {
        self.redacted_count
    }

    /// Scrubs a full string, replacing matched secrets with deterministic structural tokens.
    pub fn scrub_str(&mut self, input: &str) -> String {
        let mut current = input.to_string();
        for rule in &self.rules {
            let mut count = 0u64;
            current = rule
                .regex
                .replace_all(&current, |caps: &regex::Captures| {
                    count += 1;
                    let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    format!("<DTP:REDACTED:{}:{}>", rule.kind, short_digest(matched))
                })
                .into_owned();
            self.redacted_count += count;
        }

        let mut env_count = 0u64;
        current = self
            .env_assignment_regex
            .replace_all(&current, |caps: &regex::Captures| {
                let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let key = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let sep = caps.get(2).map(|m| m.as_str()).unwrap_or("=");
                let (quote, val) = if let Some(m) = caps.get(3) {
                    ("\"", m.as_str())
                } else if let Some(m) = caps.get(4) {
                    ("'", m.as_str())
                } else if let Some(m) = caps.get(5) {
                    ("", m.as_str())
                } else {
                    return whole.to_string();
                };
                if val.contains("<DTP:REDACTED:") || val.starts_with('$') || val.starts_with('=') {
                    return whole.to_string();
                }
                env_count += 1;
                format!(
                    "{key}{sep}{quote}<DTP:REDACTED:ENV_SECRET:{}>{quote}",
                    short_digest(val)
                )
            })
            .into_owned();
        self.redacted_count += env_count;

        if self.entropy.enabled {
            let min_len = self.entropy.min_len;
            let threshold = self.entropy.threshold;
            let mut entropy_count = 0u64;
            current = self
                .entropy_token_regex
                .replace_all(&current, |caps: &regex::Captures| {
                    let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    if !is_entropy_secret_candidate(matched, min_len, threshold) {
                        return matched.to_string();
                    }
                    entropy_count += 1;
                    format!("<DTP:REDACTED:HIGH_ENTROPY:{}>", short_digest(matched))
                })
                .into_owned();
            self.redacted_count += entropy_count;
        }

        current
    }
}

const MAX_PEM_HOLD_BYTES: usize = 4096;

/// Sliding-window wrapper ensuring secrets split across adjacent PTY chunks are still caught.
pub struct OverlapScrubber {
    inner: Scrubber,
    tail: String,
    overlap_bytes: usize,
}

impl Default for OverlapScrubber {
    fn default() -> Self {
        Self::new()
    }
}

impl OverlapScrubber {
    pub fn new() -> Self {
        Self {
            inner: Scrubber::new(),
            tail: String::new(),
            overlap_bytes: DEFAULT_OVERLAP_BYTES,
        }
    }

    pub fn with_custom_rules(custom: &[CustomRule]) -> Result<Self, ScrubConfigError> {
        Ok(Self {
            inner: Scrubber::with_custom_rules(custom)?,
            tail: String::new(),
            overlap_bytes: DEFAULT_OVERLAP_BYTES,
        })
    }

    pub fn with_config(config: &ScrubConfig) -> Result<Self, ScrubConfigError> {
        Ok(Self {
            inner: Scrubber::with_config(config)?,
            tail: String::new(),
            overlap_bytes: DEFAULT_OVERLAP_BYTES,
        })
    }

    pub fn ruleset_version(&self) -> &str {
        self.inner.ruleset_version()
    }

    pub fn redacted_count(&self) -> u64 {
        self.inner.redacted_count()
    }

    /// Pushes a streaming chunk and returns the safe-to-emit scrubbed prefix.
    pub fn push_chunk(&mut self, chunk: &str) -> String {
        self.tail.push_str(chunk);
        if self.tail.len() <= self.overlap_bytes {
            return String::new();
        }
        let mut split_at = self.tail.len() - self.overlap_bytes;
        while !self.tail.is_char_boundary(split_at) {
            split_at -= 1;
        }
        // Hold open an unclosed PEM private key block (bounded by MAX_PEM_HOLD_BYTES)
        // so multi-line keys split across PTY chunks are redacted as a single block.
        if let Some(begin_idx) = self.tail.rfind("-----BEGIN ") {
            let after_begin = &self.tail[begin_idx..];
            if after_begin.contains("PRIVATE KEY-----")
                && !after_begin.contains("-----END ")
                && after_begin.len() <= MAX_PEM_HOLD_BYTES
            {
                split_at = split_at.min(begin_idx);
            }
        }
        // Never cut through a currently visible match; retain it until complete.
        for rule in &self.inner.rules {
            for matched in rule.regex.find_iter(&self.tail) {
                if matched.start() < split_at && matched.end() >= split_at {
                    split_at = matched.start();
                }
            }
        }
        for matched in self.inner.env_assignment_regex.find_iter(&self.tail) {
            if matched.start() < split_at && matched.end() >= split_at {
                split_at = matched.start();
            }
        }
        // Retain the preceding token as well, preserving regex word boundaries and
        // multiword prefixes such as "Bearer ", bounded to 4x overlap_bytes so a
        // delimiter-free stream (e.g. minified JS or base64) cannot grow `tail` unboundedly.
        let min_split = split_at.saturating_sub(self.overlap_bytes * 4);
        while split_at > min_split {
            let c = self.tail[..split_at].chars().next_back().unwrap();
            split_at -= c.len_utf8();
            if c.is_whitespace() {
                break;
            }
        }
        while split_at > min_split {
            let c = self.tail[..split_at].chars().next_back().unwrap();
            if c.is_whitespace() {
                break;
            }
            split_at -= c.len_utf8();
        }
        if split_at == 0 {
            return String::new();
        }
        let remainder = self.tail.split_off(split_at);
        let prefix = std::mem::replace(&mut self.tail, remainder);
        self.inner.scrub_str(&prefix)
    }

    /// Flushes any remaining buffered bytes at session end.
    pub fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.tail);
        self.inner.scrub_str(&rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_secret_split_across_chunks() {
        let mut s = OverlapScrubber::new();
        let mut out = String::new();
        out.push_str(&s.push_chunk("export KEY=sk-proj-123456"));
        out.push_str(&s.push_chunk("7890abcdefghijklmno\n"));
        out.push_str(&s.finish());

        assert!(!out.contains("sk-proj-123456"));
        assert!(out.contains("<DTP:REDACTED:API_KEY:"));
        assert_eq!(s.redacted_count(), 1);
        assert_eq!(s.ruleset_version(), RULESET_VERSION);
    }

    #[test]
    fn catches_github_token_after_terminal_escape() {
        let mut scrubber = OverlapScrubber::new();
        let mut output = scrubber.push_chunk("\x1b[?25hghp_ABCD1234");
        output.push_str(&scrubber.push_chunk("EFGH5678IJKL9012\r\n"));
        output.push_str(&scrubber.finish());

        assert!(output.starts_with("\x1b[?25h<DTP:REDACTED:GITHUB_TOKEN:"));
        assert!(!output.contains("ghp_"));
        assert_eq!(scrubber.redacted_count(), 1);
    }

    #[test]
    fn preserves_normal_code_without_false_positives() {
        let mut s = Scrubber::new();
        let line = "fn main() { let client_secret = \"demo\"; println!(\"hello devtape postgres://localhost:5432/app\"); }";
        assert_eq!(s.scrub_str(line), line);
        assert_eq!(s.redacted_count(), 0);
    }

    #[test]
    fn scrubs_db_urls_pem_keys_cloud_tokens_and_env_assignments() {
        let mut s = OverlapScrubber::new();
        let mut out = String::new();
        out.push_str(&s.push_chunk("url=postgres://admin:Sup3rS3cr3t!@db.internal:5432/prod\n"));
        out.push_str(&s.push_chunk("anthropic=sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234\n"));
        out.push_str(&s.push_chunk(
            "slack=xoxb-1234567890-abcdefghijkl gitlab=glpat-1234567890abcdefghij stripe=sk_live_1234567890abcdefgh\n",
        ));
        out.push_str(&s.push_chunk(
            "DATABASE_PASSWORD=\"my_prod_db_password_99\" REDIS_SECRET=plain_redis_secret_88\n",
        ));
        out.push_str(&s.push_chunk("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA"));
        out.push_str(
            &s.push_chunk("AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=\n-----END OPENSSH PRIVATE KEY-----\n"),
        );
        out.push_str(&s.finish());

        assert!(out.contains("<DTP:REDACTED:DB_URL:"));
        assert!(!out.contains("Sup3rS3cr3t!"));
        assert!(out.contains("<DTP:REDACTED:ANTHROPIC_KEY:"));
        assert!(out.contains("<DTP:REDACTED:SLACK_TOKEN:"));
        assert!(out.contains("<DTP:REDACTED:GITLAB_TOKEN:"));
        assert!(out.contains("<DTP:REDACTED:STRIPE_KEY:"));
        assert!(out.contains("DATABASE_PASSWORD=\"<DTP:REDACTED:ENV_SECRET:"));
        assert!(out.contains("REDIS_SECRET=<DTP:REDACTED:ENV_SECRET:"));
        assert!(out.contains("<DTP:REDACTED:PRIVATE_KEY:"));
        assert!(!out.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert_eq!(s.redacted_count(), 8);
    }

    #[test]
    fn opt_in_entropy_scanning_redacts_random_tokens_without_flagging_hashes_or_code() {
        let toml = r#"
            [entropy]
            enabled = true
            min_len = 24
            threshold = 4.1

            [[redact]]
            kind = "corp_secret"
            pattern = '\bCORP_[A-Z0-9]{16}\b'
        "#;
        let cfg = ScrubConfig::parse_toml(toml).unwrap();
        assert!(cfg.entropy.enabled);
        assert_eq!(cfg.entropy.min_len, 24);

        let mut scrubber = OverlapScrubber::with_config(&cfg).unwrap();
        assert!(scrubber
            .ruleset_version()
            .starts_with("dtp-scrub-0.1+custom:"));

        let sha256 = "65db7719f6fbeb25f2df17b127589197ae4dce123fe7369fe239663eadaa8b9a";
        let snake_ident = "export_archive_with_profile_and_rules_helper";
        let random_secret = "K9mP2xQ7vL4nR8wT1yZ6bC3fH5jM0pS9";
        let mut out = scrubber.push_chunk(&format!(
            "commit={sha256} fn={snake_ident} raw=K9mP2xQ7vL4n"
        ));
        out.push_str(&scrubber.push_chunk("R8wT1yZ6bC3fH5jM0pS9\n"));
        out.push_str(&scrubber.finish());

        assert!(out.contains(sha256), "hex digest must not false-positive");
        assert!(
            out.contains(snake_ident),
            "snake_case identifier must not false-positive"
        );
        assert!(!out.contains(random_secret));
        assert!(out.contains("<DTP:REDACTED:HIGH_ENTROPY:"));
        assert_eq!(scrubber.redacted_count(), 1);
    }

    #[test]
    fn parses_devtape_toml_and_scrubs_split_custom_secret() {
        let toml = r#"
            # Project-specific redaction rules
            [[redact]]
            kind = "corp_secret"
            pattern = '\bCORP_[A-Z0-9]{16}\b'

            [[redact]]
            kind = "INTERNAL_URL"
            pattern = "https://vault\\.corp\\.internal/[A-Za-z0-9/_-]+"
        "#;
        let cfg = ScrubConfig::parse_toml(toml).unwrap();
        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.rules[0].kind, "CORP_SECRET");

        let mut scrubber = OverlapScrubber::with_custom_rules(&cfg.rules).unwrap();
        assert!(scrubber
            .ruleset_version()
            .starts_with("dtp-scrub-0.1+custom:"));
        let mut out = scrubber.push_chunk("token=CORP_ABCD1234");
        out.push_str(&scrubber.push_chunk("EFGH5678 url=https://vault.corp.internal/sec/99\n"));
        out.push_str(&scrubber.finish());

        assert!(!out.contains("CORP_ABCD1234EFGH5678"));
        assert!(!out.contains("vault.corp.internal"));
        assert!(out.contains("<DTP:REDACTED:CORP_SECRET:"));
        assert!(out.contains("<DTP:REDACTED:INTERNAL_URL:"));
        assert_eq!(scrubber.redacted_count(), 2);
    }

    #[test]
    fn rejects_invalid_devtape_toml_rules() {
        assert!(ScrubConfig::parse_toml("[[redact]]\nkind = 'BAD:KIND'\npattern = 'abc'").is_err());
        assert!(ScrubConfig::parse_toml("[[redact]]\nkind = 'OK'\npattern = '('").is_err());
        assert!(ScrubConfig::parse_toml("[[unknown]]\nkind = 'OK'\npattern = 'abc'").is_err());
        assert!(ScrubConfig::parse_toml("[entropy]\nthreshold = 99.0").is_err());
    }
}
