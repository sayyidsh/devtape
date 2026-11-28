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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubConfig {
    pub rules: Vec<CustomRule>,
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

impl ScrubConfig {
    /// Parses `.devtape.toml` containing zero or more `[[redact]]` rule tables.
    pub fn parse_toml(src: &str) -> Result<Self, ScrubConfigError> {
        let mut rules = Vec::new();
        let mut in_redact = false;
        let mut current_kind: Option<(usize, String)> = None;
        let mut current_pattern: Option<(usize, String)> = None;

        let flush_entry = |rules: &mut Vec<CustomRule>,
                           in_redact: bool,
                           kind: Option<(usize, String)>,
                           pattern: Option<(usize, String)>,
                           line: usize|
         -> Result<(), ScrubConfigError> {
            if !in_redact {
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
                if cleaned == "[[redact]]" {
                    flush_entry(
                        &mut rules,
                        in_redact,
                        current_kind.take(),
                        current_pattern.take(),
                        line_no,
                    )?;
                    in_redact = true;
                    continue;
                }
                return Err(ScrubConfigError::Parse {
                    line: line_no,
                    message: format!("unsupported table header '{cleaned}' (expected [[redact]])"),
                });
            }
            if !in_redact {
                return Err(ScrubConfigError::Parse {
                    line: line_no,
                    message: "key-value pairs must appear under a [[redact]] header".into(),
                });
            }
            let Some((key, value)) = cleaned.split_once('=') else {
                return Err(ScrubConfigError::Parse {
                    line: line_no,
                    message: "expected 'key = value'".into(),
                });
            };
            match key.trim() {
                "kind" => {
                    if current_kind.is_some() {
                        return Err(ScrubConfigError::Parse {
                            line: line_no,
                            message: "duplicate 'kind' in [[redact]] table".into(),
                        });
                    }
                    current_kind = Some((line_no, parse_toml_string(value, line_no)?));
                }
                "pattern" => {
                    if current_pattern.is_some() {
                        return Err(ScrubConfigError::Parse {
                            line: line_no,
                            message: "duplicate 'pattern' in [[redact]] table".into(),
                        });
                    }
                    current_pattern = Some((line_no, parse_toml_string(value, line_no)?));
                }
                other => {
                    return Err(ScrubConfigError::Parse {
                        line: line_no,
                        message: format!(
                            "unknown key '{other}' in [[redact]] table (expected 'kind' or 'pattern')"
                        ),
                    });
                }
            }
        }

        flush_entry(
            &mut rules,
            in_redact,
            current_kind,
            current_pattern,
            src.lines().count().max(1),
        )?;
        Ok(Self { rules })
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

/// Computes the deterministic `RedactionAttestation.ruleset_version` string.
pub fn compute_ruleset_version(custom: &[CustomRule]) -> String {
    if custom.is_empty() {
        return RULESET_VERSION.to_string();
    }
    let mut hasher = blake3::Hasher::new();
    for rule in custom {
        let normalized = normalize_kind(&rule.kind).unwrap_or_else(|_| rule.kind.clone());
        hasher.update(normalized.as_bytes());
        hasher.update(&[0]);
        hasher.update(rule.pattern.as_bytes());
        hasher.update(b"\n");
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
    ruleset_version: String,
    redacted_count: u64,
}

impl Default for Scrubber {
    fn default() -> Self {
        Self::new()
    }
}

impl Scrubber {
    pub fn new() -> Self {
        Self::with_custom_rules(&[]).expect("valid built-in scrubber rules")
    }

    pub fn with_custom_rules(custom: &[CustomRule]) -> Result<Self, ScrubConfigError> {
        let defs: &[(&str, &str)] = &[
            ("AWS_KEY", r"\bAKIA[0-9A-Z]{16}\b"),
            (
                "GITHUB_TOKEN",
                // A terminal escape can end in a letter immediately before a token.
                r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}",
            ),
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

        let mut normalized_custom = Vec::with_capacity(custom.len());
        for item in custom {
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

        Ok(Self {
            rules,
            ruleset_version: compute_ruleset_version(&normalized_custom),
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
                    let digest = blake3::hash(matched.as_bytes()).to_hex();
                    let short = &digest[..6];
                    format!("<DTP:REDACTED:{}:{}>", rule.kind, short)
                })
                .into_owned();
            self.redacted_count += count;
        }
        current
    }
}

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
        // Never cut through a currently visible match; retain it until complete.
        for rule in &self.inner.rules {
            for matched in rule.regex.find_iter(&self.tail) {
                if matched.start() < split_at && matched.end() >= split_at {
                    split_at = matched.start();
                }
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
        let line = "fn main() { println!(\"hello devtape\"); }";
        assert_eq!(s.scrub_str(line), line);
        assert_eq!(s.redacted_count(), 0);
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
    }
}
