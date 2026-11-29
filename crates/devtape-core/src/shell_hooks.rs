use crate::CoreError;
use devtape_scrub::{ScrubConfig, Scrubber};
use dtp_codec::{sanitize_ansi_for_replay, CoreEvent, HlcTimestamp};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
    Pwsh,
}

impl ShellKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zsh" => Ok(Self::Zsh),
            "bash" | "sh" => Ok(Self::Bash),
            "fish" => Ok(Self::Fish),
            "pwsh" | "powershell" => Ok(Self::Pwsh),
            other => Err(format!(
                "unsupported shell '{other}' (expected 'zsh', 'bash', 'fish', or 'pwsh')"
            )),
        }
    }
}

/// Renders an idempotent shell integration script that emits per-command start/end markers
/// to `$DTP_SHELL_EVENTS_DIR` when running inside `devtape record --shell-hooks`.
pub fn render_shell_hook(kind: ShellKind) -> &'static str {
    match kind {
        ShellKind::Zsh => {
            r#"# DevTape shell integration for zsh (eval "$(devtape shell-hook zsh)")
if [ -z "${_DEVTAPE_HOOK_LOADED:-}" ]; then
  typeset -g _DEVTAPE_HOOK_LOADED=1
  typeset -gi _DEVTAPE_CMD_SEQ=0
  typeset -g _DEVTAPE_ACTIVE_ID=""
  zmodload zsh/datetime 2>/dev/null || true
  _devtape_preexec() {
    [ -n "${DTP_SHELL_EVENTS_DIR:-}" ] && [ -d "${DTP_SHELL_EVENTS_DIR}" ] || return 0
    _DEVTAPE_CMD_SEQ=$((_DEVTAPE_CMD_SEQ + 1))
    _DEVTAPE_ACTIVE_ID="$$-${_DEVTAPE_CMD_SEQ}"
    local base="${DTP_SHELL_EVENTS_DIR}/${_DEVTAPE_ACTIVE_ID}"
    local ts
    LC_NUMERIC=C ts="${EPOCHREALTIME:-$(date +%s)}"
    printf '%s' "$1" > "${base}.cmd" 2>/dev/null || return 0
    printf '%s\n' "${ts}" > "${base}.start.tmp" 2>/dev/null && mv "${base}.start.tmp" "${base}.start" 2>/dev/null || true
  }
  _devtape_precmd() {
    local ec=$?
    [ -n "${_DEVTAPE_ACTIVE_ID:-}" ] && [ -n "${DTP_SHELL_EVENTS_DIR:-}" ] && [ -d "${DTP_SHELL_EVENTS_DIR}" ] || return "${ec}"
    local base="${DTP_SHELL_EVENTS_DIR}/${_DEVTAPE_ACTIVE_ID}"
    local ts
    LC_NUMERIC=C ts="${EPOCHREALTIME:-$(date +%s)}"
    _DEVTAPE_ACTIVE_ID=""
    printf '%s\n%s\n' "${ec}" "${ts}" > "${base}.done.tmp" 2>/dev/null && mv "${base}.done.tmp" "${base}.done" 2>/dev/null || true
    return "${ec}"
  }
  autoload -Uz add-zsh-hook
  add-zsh-hook preexec _devtape_preexec
  add-zsh-hook precmd _devtape_precmd
  add-zsh-hook zshexit _devtape_precmd
fi
"#
        }
        ShellKind::Bash => {
            r#"# DevTape shell integration for bash (eval "$(devtape shell-hook bash)")
if [ -z "${_DEVTAPE_HOOK_LOADED:-}" ]; then
  _DEVTAPE_HOOK_LOADED=1
  _DEVTAPE_CMD_SEQ=0
  _DEVTAPE_ACTIVE_ID=""
  _DEVTAPE_AT_PROMPT=1
  _devtape_flush_done() {
    local ec=$1
    if [ -n "${_DEVTAPE_ACTIVE_ID:-}" ] && [ -n "${DTP_SHELL_EVENTS_DIR:-}" ] && [ -d "${DTP_SHELL_EVENTS_DIR}" ]; then
      local base="${DTP_SHELL_EVENTS_DIR}/${_DEVTAPE_ACTIVE_ID}"
      local ts
      LC_NUMERIC=C ts="${EPOCHREALTIME:-$(date +%s)}"
      _DEVTAPE_ACTIVE_ID=""
      printf '%s\n%s\n' "${ec}" "${ts}" > "${base}.done.tmp" 2>/dev/null && mv "${base}.done.tmp" "${base}.done" 2>/dev/null || true
    fi
  }
  _devtape_prompt_cmd() {
    local ec=$?
    _devtape_flush_done "${ec}"
    _DEVTAPE_AT_PROMPT=1
    return "${ec}"
  }
  _devtape_debug_trap() {
    local _dtp_ec=$?
    [ "${_DEVTAPE_AT_PROMPT:-0}" = "1" ] || return "${_dtp_ec}"
    [ -n "${DTP_SHELL_EVENTS_DIR:-}" ] && [ -d "${DTP_SHELL_EVENTS_DIR}" ] || return "${_dtp_ec}"
    case "${BASH_COMMAND}" in
      _devtape_*) return "${_dtp_ec}" ;;
    esac
    _DEVTAPE_AT_PROMPT=0
    _DEVTAPE_CMD_SEQ=$((_DEVTAPE_CMD_SEQ + 1))
    _DEVTAPE_ACTIVE_ID="$$-${_DEVTAPE_CMD_SEQ}"
    local base="${DTP_SHELL_EVENTS_DIR}/${_DEVTAPE_ACTIVE_ID}"
    local ts
    LC_NUMERIC=C ts="${EPOCHREALTIME:-$(date +%s)}"
    printf '%s' "${BASH_COMMAND}" > "${base}.cmd" 2>/dev/null || return "${_dtp_ec}"
    printf '%s\n' "${ts}" > "${base}.start.tmp" 2>/dev/null && mv "${base}.start.tmp" "${base}.start" 2>/dev/null || true
    return "${_dtp_ec}"
  }
  _devtape_exit_trap() {
    local ec=$?
    _devtape_flush_done "${ec}"
  }
  PROMPT_COMMAND="_devtape_prompt_cmd${PROMPT_COMMAND:+; $PROMPT_COMMAND}"
  trap '_devtape_exit_trap' EXIT
  trap '_devtape_debug_trap' DEBUG
fi
"#
        }
        ShellKind::Fish => {
            r#"# DevTape shell integration for fish (devtape shell-hook fish | source)
if not set -q _DEVTAPE_HOOK_LOADED
    set -g _DEVTAPE_HOOK_LOADED 1
    set -g _DEVTAPE_CMD_SEQ 0
    set -g _DEVTAPE_ACTIVE_ID ""
    function _devtape_preexec --on-event fish_preexec
        test -n "$DTP_SHELL_EVENTS_DIR"; and test -d "$DTP_SHELL_EVENTS_DIR"; or return
        set -g _DEVTAPE_CMD_SEQ (math $_DEVTAPE_CMD_SEQ + 1)
        set -g _DEVTAPE_ACTIVE_ID "$fish_pid-$_DEVTAPE_CMD_SEQ"
        set -l base "$DTP_SHELL_EVENTS_DIR/$_DEVTAPE_ACTIVE_ID"
        printf '%s' "$argv[1]" > "$base.cmd"
        date +%s > "$base.start.tmp"; and mv "$base.start.tmp" "$base.start"
    end
    function _devtape_postexec --on-event fish_postexec
        set -l ec $status
        test -n "$_DEVTAPE_ACTIVE_ID"; and test -n "$DTP_SHELL_EVENTS_DIR"; and test -d "$DTP_SHELL_EVENTS_DIR"; or return
        set -l base "$DTP_SHELL_EVENTS_DIR/$_DEVTAPE_ACTIVE_ID"
        set -g _DEVTAPE_ACTIVE_ID ""
        printf '%s\n%s\n' "$ec" (date +%s) > "$base.done.tmp"; and mv "$base.done.tmp" "$base.done"
    end
end
"#
        }
        ShellKind::Pwsh => {
            r#"# DevTape shell integration for PowerShell (Invoke-Expression (& devtape shell-hook pwsh))
if (-not $Global:_DevTapeHookLoaded) {
    $Global:_DevTapeHookLoaded = $true
    $Global:_DevTapeLastHistoryId = (Get-History -Count 1 -ErrorAction SilentlyContinue).Id
    $Global:_DevTapeOrigPrompt = $function:prompt
    function Global:prompt {
        $realSuccess = $?
        $realExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } elseif ($realSuccess) { 0 } else { 1 }
        if ($env:DTP_SHELL_EVENTS_DIR -and (Test-Path $env:DTP_SHELL_EVENTS_DIR)) {
            $hist = Get-History -Count 1 -ErrorAction SilentlyContinue
            if ($hist -and $hist.Id -ne $Global:_DevTapeLastHistoryId) {
                $Global:_DevTapeLastHistoryId = $hist.Id
                $id = "$PID-$($hist.Id)"
                $base = Join-Path $env:DTP_SHELL_EVENTS_DIR $id
                $startSec = (([DateTimeOffset]$hist.StartExecutionTime).ToUnixTimeMilliseconds() / 1000.0).ToString("F3", [System.Globalization.CultureInfo]::InvariantCulture)
                $endSec = (([DateTimeOffset]$hist.EndExecutionTime).ToUnixTimeMilliseconds() / 1000.0).ToString("F3", [System.Globalization.CultureInfo]::InvariantCulture)
                [System.IO.File]::WriteAllText("$base.cmd", $hist.CommandLine)
                [System.IO.File]::WriteAllText("$base.start", "$startSec`n")
                [System.IO.File]::WriteAllText("$base.done", "$realExit`n$endSec`n")
            }
        }
        if ($Global:_DevTapeOrigPrompt) { & $Global:_DevTapeOrigPrompt } else { "PS $($executionContext.SessionState.Path.CurrentLocation)$('>' * ($nestedPromptLevel + 1)) " }
    }
}
"#
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShellSpanEvent {
    pub hlc: HlcTimestamp,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub event: CoreEvent,
}

#[derive(Debug, Clone)]
pub struct CollectedShellHooks {
    pub events: Vec<ShellSpanEvent>,
    pub redacted_count: u64,
    pub completed_command_count: usize,
}

fn read_lossy(path: &Path) -> String {
    fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

fn normalize_epoch_radix(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut normalized = String::with_capacity(trimmed.len());
    let mut saw_dot = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            normalized.push(ch);
        } else if !saw_dot && !normalized.is_empty() {
            normalized.push('.');
            saw_dot = true;
        } else {
            break;
        }
    }
    normalized
}

fn parse_epoch_seconds_ms(raw: &str, fallback_ms: u64) -> u64 {
    let normalized = normalize_epoch_radix(raw);
    if let Ok(secs_f64) = normalized.parse::<f64>() {
        if secs_f64.is_finite() && secs_f64 > 1_000_000.0 {
            return (secs_f64 * 1_000.0).round() as u64;
        }
    }
    fallback_ms
}

fn file_mtime_ms(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Reads `$DTP_SHELL_EVENTS_DIR` marker triplets (`<id>.cmd`, `<id>.start`, `<id>.done`),
/// scrubs command labels with `Scrubber::with_config`, and produces child `SpanStart`/`SpanEnd` events.
pub fn collect_shell_hook_events(
    dir: &Path,
    root_span_id: &str,
    scrub_config: &ScrubConfig,
) -> Result<CollectedShellHooks, CoreError> {
    if !dir.is_dir() {
        return Ok(CollectedShellHooks {
            events: Vec::new(),
            redacted_count: 0,
            completed_command_count: 0,
        });
    }

    let mut scrubber = Scrubber::with_config(scrub_config)?;
    let mut ids: BTreeMap<String, ()> = BTreeMap::new();

    for item in fs::read_dir(dir)? {
        let path = item?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("start") {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                ids.insert(stem.to_string(), ());
            }
        }
    }

    struct RawHookRecord {
        start_ms: u64,
        end_ms: Option<(u64, i32)>,
        span_id: String,
        label: String,
    }

    let mut raw_records = Vec::with_capacity(ids.len());
    let mut completed_command_count = 0usize;

    for (idx, id) in ids.keys().enumerate() {
        let start_path = dir.join(format!("{id}.start"));
        let cmd_path = dir.join(format!("{id}.cmd"));
        let done_path = dir.join(format!("{id}.done"));

        let start_fallback = file_mtime_ms(&start_path);
        let start_raw = read_lossy(&start_path);
        let mut start_ms = parse_epoch_seconds_ms(&start_raw, start_fallback);
        // If shell `date +%s` had whole-second resolution, prefer higher-precision file mtime within the same second.
        if !normalize_epoch_radix(&start_raw).contains('.')
            && start_fallback.abs_diff(start_ms) < 1_500
        {
            start_ms = start_fallback;
        }

        let cmd_raw = read_lossy(&cmd_path);
        let scrubbed_cmd = sanitize_ansi_for_replay(&scrubber.scrub_str(cmd_raw.trim()));
        if scrubbed_cmd.is_empty() {
            continue;
        }

        let end_info = if done_path.is_file() {
            completed_command_count += 1;
            let done_fallback = file_mtime_ms(&done_path).max(start_ms);
            let done_raw = read_lossy(&done_path);
            let mut lines = done_raw.lines();
            let exit_code = lines
                .next()
                .and_then(|l| l.trim().parse::<i32>().ok())
                .unwrap_or(0);
            let end_ts_str = lines.next().unwrap_or("");
            let mut end_ms = parse_epoch_seconds_ms(end_ts_str, done_fallback);
            if !normalize_epoch_radix(end_ts_str).contains('.')
                && done_fallback.abs_diff(end_ms) < 1_500
            {
                end_ms = done_fallback;
            }
            Some((end_ms.max(start_ms), exit_code))
        } else {
            None
        };

        let digest = blake3::hash(format!("{id}:{idx}").as_bytes()).to_hex();
        let span_id = format!("sp_sh_{}", &digest[..10]);
        raw_records.push(RawHookRecord {
            start_ms,
            end_ms: end_info,
            span_id,
            label: scrubbed_cmd,
        });
    }

    raw_records.sort_by(|a, b| {
        a.start_ms
            .cmp(&b.start_ms)
            .then_with(|| a.span_id.cmp(&b.span_id))
    });

    let base_ms = raw_records.first().map(|r| r.start_ms).unwrap_or(0);
    let mut clock = HlcTimestamp {
        physical_ms: base_ms,
        logical: 0,
        node_id: 4,
    };

    let mut timed: Vec<(u64, u8, String, CoreEvent)> = Vec::new();
    for rec in raw_records {
        timed.push((
            rec.start_ms,
            0,
            rec.span_id.clone(),
            CoreEvent::SpanStart {
                kind: "shell_command".into(),
                label: rec.label,
            },
        ));
        if let Some((end_ms, exit_code)) = rec.end_ms {
            timed.push((
                end_ms,
                1,
                rec.span_id,
                CoreEvent::SpanEnd {
                    exit_code,
                    duration_ms: end_ms.saturating_sub(rec.start_ms),
                },
            ));
        }
    }

    timed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let events = timed
        .into_iter()
        .map(|(wall_ms, _, span_id, event)| ShellSpanEvent {
            hlc: clock.tick(wall_ms),
            span_id,
            parent_span_id: Some(root_span_id.to_string()),
            event,
        })
        .collect();

    Ok(CollectedShellHooks {
        events,
        redacted_count: scrubber.redacted_count(),
        completed_command_count,
    })
}
