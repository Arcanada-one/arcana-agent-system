//! Atomic cost and normalized token accounting with budget circuit breaker.
//!
//! Hot counters live in [`AtomicU64`] / [`AtomicBool`] for lock-free updates
//! from the agent loop; the public type is [`Send`] + [`Sync`] so it can be
//! wrapped in `Arc` and shared across the dispatcher and worker threads. Costs
//! are stored as integer micro-USD (`USD * 1e6`) to avoid floating-point drift
//! across thousands of incremental updates.
//!
//! ## Cross-provider cache-token normalization
//!
//! Providers disagree on whether `input_tokens` includes cached tokens:
//!
//! - **`OpenAI` Responses API:** `input_tokens` ALREADY includes
//!   `input_tokens_details.cached_tokens`. Adding them would double-count
//!   prompt tokens. Therefore `total_input_tokens = input_tokens` and
//!   `uncached_input_tokens = input_tokens.saturating_sub(cached_tokens)`.
//! - **Anthropic Messages API:** `input_tokens` is strictly the uncached
//!   portion, reported alongside `cache_read_input_tokens` and
//!   `cache_creation_input_tokens`. Therefore
//!   `total_input_tokens = input_tokens + cache_read_input_tokens + cache_creation_input_tokens`.
//!
//! Whenever a provider omits cache counters, the normalized fields stay `None`
//! and render as [`NOT_MEASURED`] — never silently coerced to `0`.

// Costs are clamped to the non-negative finite domain before cast. The
// f64 -> u64 conversion would only truncate for amounts above ~1.8e13 USD,
// well outside any realistic agent budget; the inverse direction stays
// inside the 2^53 mantissa range for the same reason.
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MICROS_PER_USD: f64 = 1_000_000.0;

/// Canonical display label for an unmeasured counter.
pub const NOT_MEASURED: &str = "NOT_MEASURED";

/// Normalized, provider-independent token accounting for a single LLM call.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NormalizedTokenUsage {
    /// Total input tokens processed (cached + cache-write + uncached).
    pub total_input_tokens: u64,
    /// Input tokens processed without a cache hit or cache write.
    pub uncached_input_tokens: u64,
    /// Tokens served from prompt cache. `None` means `NOT_MEASURED` (never `0`).
    #[serde(default)]
    pub cache_read_tokens: Option<u64>,
    /// Tokens written into prompt cache. `None` means `NOT_MEASURED` (never `0`).
    #[serde(default)]
    pub cache_write_tokens: Option<u64>,
    /// Output / completion tokens generated.
    pub output_tokens: u64,
}

impl NormalizedTokenUsage {
    /// Build a normalized record when the upstream did not report cache
    /// metrics. Both cache fields stay `None` (`NOT_MEASURED`).
    #[must_use]
    pub const fn from_unmeasured(input_tokens: u64, output_tokens: u64) -> Self {
        Self {
            total_input_tokens: input_tokens,
            uncached_input_tokens: input_tokens,
            cache_read_tokens: None,
            cache_write_tokens: None,
            output_tokens,
        }
    }

    /// Fraction of total input tokens served from prompt cache (`0.0..=1.0`).
    ///
    /// Returns `None` (`NOT_MEASURED`) when `cache_read_tokens` is `None` or
    /// `total_input_tokens` is zero.
    #[must_use]
    pub fn cache_hit_ratio(&self) -> Option<f64> {
        let read = self.cache_read_tokens?;
        if self.total_input_tokens == 0 {
            return None;
        }
        Some(read as f64 / self.total_input_tokens as f64)
    }

    /// Render `cache_read_tokens` as a decimal string or [`NOT_MEASURED`].
    #[must_use]
    pub fn format_cache_read(&self) -> String {
        format_optional_counter(self.cache_read_tokens)
    }

    /// Render `cache_write_tokens` as a decimal string or [`NOT_MEASURED`].
    #[must_use]
    pub fn format_cache_write(&self) -> String {
        format_optional_counter(self.cache_write_tokens)
    }

    /// Render [`Self::cache_hit_ratio`] as a percentage or [`NOT_MEASURED`].
    #[must_use]
    pub fn format_cache_hit_ratio(&self) -> String {
        format_optional_ratio(self.cache_hit_ratio())
    }
}

/// Nested `input_tokens_details` object from the `OpenAI` Responses API.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenAiInputTokensDetails {
    #[serde(default)]
    pub cached_tokens: Option<u64>,
}

/// Raw usage payload from the `OpenAI` Responses API.
///
/// `input_tokens` ALREADY includes cached tokens; normalizing MUST NOT add
/// `cached_tokens` to `input_tokens`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenAiResponsesUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub input_tokens_details: Option<OpenAiInputTokensDetails>,
    /// Optional cache-write counter when surfaced by a compatible gateway.
    #[serde(default)]
    pub cache_write_tokens: Option<u64>,
}

impl OpenAiResponsesUsage {
    /// Normalize an `OpenAI` Responses API usage payload without double-counting
    /// cached input tokens.
    #[must_use]
    pub fn normalize(&self) -> NormalizedTokenUsage {
        let cache_read_tokens = self
            .input_tokens_details
            .as_ref()
            .and_then(|details| details.cached_tokens);
        let cache_write_tokens = self.cache_write_tokens;
        let total_input_tokens = self.input_tokens;
        let uncached_input_tokens = total_input_tokens
            .saturating_sub(cache_read_tokens.unwrap_or(0))
            .saturating_sub(cache_write_tokens.unwrap_or(0));

        NormalizedTokenUsage {
            total_input_tokens,
            uncached_input_tokens,
            cache_read_tokens,
            cache_write_tokens,
            output_tokens: self.output_tokens,
        }
    }
}

/// Raw usage payload from the Anthropic Messages API.
///
/// `input_tokens` excludes both `cache_read_input_tokens` and
/// `cache_creation_input_tokens`; total input is their sum.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnthropicMessagesUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_input_tokens: Option<u64>,
    #[serde(default)]
    pub cache_creation_input_tokens: Option<u64>,
}

impl AnthropicMessagesUsage {
    /// Normalize an Anthropic Messages API usage payload by summing uncached,
    /// cache-read, and cache-creation input tokens.
    #[must_use]
    pub const fn normalize(&self) -> NormalizedTokenUsage {
        let cache_read_tokens = self.cache_read_input_tokens;
        let cache_write_tokens = self.cache_creation_input_tokens;
        let uncached_input_tokens = self.input_tokens;
        let total_input_tokens = uncached_input_tokens
            .saturating_add(match cache_read_tokens {
                Some(v) => v,
                None => 0,
            })
            .saturating_add(match cache_write_tokens {
                Some(v) => v,
                None => 0,
            });

        NormalizedTokenUsage {
            total_input_tokens,
            uncached_input_tokens,
            cache_read_tokens,
            cache_write_tokens,
            output_tokens: self.output_tokens,
        }
    }
}

/// Format an optional token counter, rendering `None` as [`NOT_MEASURED`].
#[must_use]
pub fn format_optional_counter(value: Option<u64>) -> String {
    match value {
        Some(count) => count.to_string(),
        None => NOT_MEASURED.to_owned(),
    }
}

/// Format an optional cache-hit ratio (`0.0..=1.0`), rendering `None` as
/// [`NOT_MEASURED`].
#[must_use]
pub fn format_optional_ratio(ratio: Option<f64>) -> String {
    match ratio {
        Some(value) => format!("{:.1}%", value * 100.0),
        None => NOT_MEASURED.to_owned(),
    }
}

/// Aggregator for tokens, cache metrics, calls, and cost across a single agent
/// run.
#[derive(Debug, Default)]
pub struct CostTracker {
    tokens_in: AtomicU64,
    uncached_tokens_in: AtomicU64,
    cache_read_tokens: AtomicU64,
    cache_read_measured: AtomicBool,
    cache_write_tokens: AtomicU64,
    cache_write_measured: AtomicBool,
    tokens_out: AtomicU64,
    cost_usd_micros: AtomicU64,
    calls: AtomicU64,
}

impl CostTracker {
    /// Construct a fresh tracker with all counters at zero and cache metrics
    /// unmeasured (`None`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one upstream LLM call's accounting fields when cache metrics are
    /// not reported (`None` / `NOT_MEASURED`).
    ///
    /// Negative or non-finite `usd` values clamp to zero so a misbehaving
    /// connector cannot drive the running total backwards.
    pub fn record_llm_call(&self, model: &str, tokens_in: u32, tokens_out: u32, usd: f64) {
        let usage =
            NormalizedTokenUsage::from_unmeasured(u64::from(tokens_in), u64::from(tokens_out));
        self.record_normalized_usage(model, &usage, usd);
    }

    /// Record one upstream LLM call with normalized cross-provider token and
    /// cache counters.
    ///
    /// Missing cache fields (`None`) never flip the measured flags, so
    /// unmeasured providers stay `None` (`NOT_MEASURED`) instead of `0`.
    pub fn record_normalized_usage(&self, _model: &str, usage: &NormalizedTokenUsage, usd: f64) {
        let micros = if usd.is_finite() && usd > 0.0 {
            (usd * MICROS_PER_USD).round() as u64
        } else {
            0
        };
        self.tokens_in
            .fetch_add(usage.total_input_tokens, Ordering::Relaxed);
        self.uncached_tokens_in
            .fetch_add(usage.uncached_input_tokens, Ordering::Relaxed);
        if let Some(read) = usage.cache_read_tokens {
            self.cache_read_tokens.fetch_add(read, Ordering::Relaxed);
            self.cache_read_measured.store(true, Ordering::Release);
        }
        if let Some(write) = usage.cache_write_tokens {
            self.cache_write_tokens.fetch_add(write, Ordering::Relaxed);
            self.cache_write_measured.store(true, Ordering::Release);
        }
        self.tokens_out
            .fetch_add(usage.output_tokens, Ordering::Relaxed);
        self.cost_usd_micros.fetch_add(micros, Ordering::Relaxed);
        self.calls.fetch_add(1, Ordering::Relaxed);
    }

    /// Compare the running cost against an optional cap (USD).
    ///
    /// Returns [`Err`] when the cap is set and the accumulated cost has
    /// strictly exceeded it. A `None` cap is treated as «no limit».
    ///
    /// # Errors
    ///
    /// Returns [`BudgetExceeded`] when the observed cost is greater than
    /// the supplied cap.
    pub fn check_budget(&self, cap_usd: Option<f64>) -> Result<(), BudgetExceeded> {
        let Some(cap) = cap_usd else { return Ok(()) };
        if !cap.is_finite() || cap < 0.0 {
            return Ok(());
        }
        let observed_micros = self.cost_usd_micros.load(Ordering::Relaxed);
        let cap_micros = (cap * MICROS_PER_USD).round() as u64;
        if observed_micros > cap_micros {
            return Err(BudgetExceeded {
                observed_usd: observed_micros as f64 / MICROS_PER_USD,
                cap_usd: cap,
            });
        }
        Ok(())
    }

    /// Point-in-time copy of the aggregate counters.
    #[must_use]
    pub fn snapshot(&self) -> CostSnapshot {
        let total_input_tokens = self.tokens_in.load(Ordering::Relaxed);
        let uncached_input_tokens = self.uncached_tokens_in.load(Ordering::Relaxed);
        let cache_read_tokens = if self.cache_read_measured.load(Ordering::Acquire) {
            Some(self.cache_read_tokens.load(Ordering::Relaxed))
        } else {
            None
        };
        let cache_write_tokens = if self.cache_write_measured.load(Ordering::Acquire) {
            Some(self.cache_write_tokens.load(Ordering::Relaxed))
        } else {
            None
        };
        let output_tokens = self.tokens_out.load(Ordering::Relaxed);
        let cost_usd_micros = self.cost_usd_micros.load(Ordering::Relaxed);
        let total_calls = self.calls.load(Ordering::Relaxed);

        CostSnapshot {
            total_tokens_in: total_input_tokens,
            total_input_tokens,
            uncached_input_tokens,
            cache_read_tokens,
            cache_write_tokens,
            total_tokens_out: output_tokens,
            output_tokens,
            total_cost_usd_micros: cost_usd_micros,
            cost_usd_micros,
            total_calls,
        }
    }
}

/// Wire helper enabling backward-compatible deserialization of legacy
/// [`CostSnapshot`] JSON payloads that only carried `total_tokens_in`,
/// `total_tokens_out`, `total_cost_usd_micros`, and `total_calls`.
#[derive(Deserialize)]
struct CostSnapshotWire {
    #[serde(default)]
    total_tokens_in: u64,
    #[serde(default)]
    total_input_tokens: Option<u64>,
    #[serde(default)]
    uncached_input_tokens: Option<u64>,
    #[serde(default)]
    cache_read_tokens: Option<u64>,
    #[serde(default)]
    cache_write_tokens: Option<u64>,
    #[serde(default)]
    total_tokens_out: u64,
    #[serde(default)]
    output_tokens: Option<u64>,
    #[serde(default)]
    total_cost_usd_micros: u64,
    #[serde(default)]
    cost_usd_micros: Option<u64>,
    #[serde(default)]
    total_calls: u64,
}

impl From<CostSnapshotWire> for CostSnapshot {
    fn from(wire: CostSnapshotWire) -> Self {
        let total_input_tokens = wire.total_input_tokens.unwrap_or(wire.total_tokens_in);
        let uncached_input_tokens = wire.uncached_input_tokens.unwrap_or_else(|| {
            total_input_tokens
                .saturating_sub(wire.cache_read_tokens.unwrap_or(0))
                .saturating_sub(wire.cache_write_tokens.unwrap_or(0))
        });
        let output_tokens = wire.output_tokens.unwrap_or(wire.total_tokens_out);
        let cost_usd_micros = wire.cost_usd_micros.unwrap_or(wire.total_cost_usd_micros);

        Self {
            total_tokens_in: total_input_tokens,
            total_input_tokens,
            uncached_input_tokens,
            cache_read_tokens: wire.cache_read_tokens,
            cache_write_tokens: wire.cache_write_tokens,
            total_tokens_out: output_tokens,
            output_tokens,
            total_cost_usd_micros: cost_usd_micros,
            cost_usd_micros,
            total_calls: wire.total_calls,
        }
    }
}

/// Immutable copy of the tracker counters at a single instant.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(from = "CostSnapshotWire")]
pub struct CostSnapshot {
    /// Legacy alias for [`Self::total_input_tokens`].
    pub total_tokens_in: u64,
    /// Normalized total input tokens (cached + cache-write + uncached).
    pub total_input_tokens: u64,
    /// Input tokens not served from or written to cache.
    pub uncached_input_tokens: u64,
    /// Tokens served from prompt cache (`None` = `NOT_MEASURED`).
    pub cache_read_tokens: Option<u64>,
    /// Tokens written into prompt cache (`None` = `NOT_MEASURED`).
    pub cache_write_tokens: Option<u64>,
    /// Legacy alias for [`Self::output_tokens`].
    pub total_tokens_out: u64,
    /// Output / completion tokens generated.
    pub output_tokens: u64,
    /// Legacy alias for [`Self::cost_usd_micros`].
    pub total_cost_usd_micros: u64,
    /// Total cost in integer micro-USD (`USD * 1e6`).
    pub cost_usd_micros: u64,
    /// Total LLM calls recorded.
    pub total_calls: u64,
}

impl CostSnapshot {
    /// Construct a snapshot with unmeasured cache fields (`None`).
    #[must_use]
    pub const fn from_totals(
        total_input_tokens: u64,
        output_tokens: u64,
        cost_usd_micros: u64,
        total_calls: u64,
    ) -> Self {
        Self {
            total_tokens_in: total_input_tokens,
            total_input_tokens,
            uncached_input_tokens: total_input_tokens,
            cache_read_tokens: None,
            cache_write_tokens: None,
            total_tokens_out: output_tokens,
            output_tokens,
            total_cost_usd_micros: cost_usd_micros,
            cost_usd_micros,
            total_calls,
        }
    }

    /// Fraction of total input tokens served from prompt cache (`0.0..=1.0`).
    ///
    /// Returns `None` (`NOT_MEASURED`) when `cache_read_tokens` is `None` or
    /// `total_input_tokens` is zero.
    #[must_use]
    pub fn cache_hit_ratio(&self) -> Option<f64> {
        let read = self.cache_read_tokens?;
        let total = self.total_input_tokens.max(self.total_tokens_in);
        if total == 0 {
            return None;
        }
        Some(read as f64 / total as f64)
    }

    /// Render `cache_read_tokens` or [`NOT_MEASURED`].
    #[must_use]
    pub fn format_cache_read(&self) -> String {
        format_optional_counter(self.cache_read_tokens)
    }

    /// Render `cache_write_tokens` or [`NOT_MEASURED`].
    #[must_use]
    pub fn format_cache_write(&self) -> String {
        format_optional_counter(self.cache_write_tokens)
    }

    /// Render [`Self::cache_hit_ratio`] or [`NOT_MEASURED`].
    #[must_use]
    pub fn format_cache_hit_ratio(&self) -> String {
        format_optional_ratio(self.cache_hit_ratio())
    }
}

/// Signalled when the running cost has crossed the configured cap.
#[derive(Debug, Clone, Copy, Error)]
#[error("cost budget exceeded: observed ${observed_usd:.6}, cap ${cap_usd:.6}")]
pub struct BudgetExceeded {
    pub observed_usd: f64,
    pub cap_usd: f64,
}

/// Sliding time-window cost tracker backed by a [`crate::seams::ClockSeam`].
///
/// Tracks spend events timestamped by the injected clock so window expiry and
/// cap enforcement are deterministic in offline tests without sleeping.
#[derive(Debug)]
pub struct CostWindow {
    tracker: std::sync::Arc<CostTracker>,
    clock: std::sync::Arc<dyn crate::seams::ClockSeam>,
    window: std::time::Duration,
    entries: std::sync::Mutex<std::collections::VecDeque<(tokio::time::Instant, u64)>>,
}

impl CostWindow {
    /// Construct a sliding cost window over `tracker` using `clock`.
    #[must_use]
    pub fn new(
        tracker: std::sync::Arc<CostTracker>,
        clock: std::sync::Arc<dyn crate::seams::ClockSeam>,
        window: std::time::Duration,
    ) -> Self {
        Self {
            tracker,
            clock,
            window,
            entries: std::sync::Mutex::new(std::collections::VecDeque::new()),
        }
    }

    /// Record spend (USD) at the current seam clock instant.
    ///
    /// Negative or non-finite inputs clamp to zero.
    pub fn record_usd(&self, usd: f64) {
        let micros = if usd.is_finite() && usd > 0.0 {
            (usd * MICROS_PER_USD).round() as u64
        } else {
            0
        };
        let now = self.clock.now_instant();
        self.tracker.record_llm_call("window", 0, 0, usd);
        if let Ok(mut guard) = self.entries.lock() {
            Self::prune_locked(&mut guard, now, self.window);
            if micros > 0 {
                guard.push_back((now, micros));
            }
        }
    }

    /// Total micro-USD recorded within the active window at `clock.now_instant()`.
    #[must_use]
    pub fn spent_micros_in_window(&self) -> u64 {
        let now = self.clock.now_instant();
        if let Ok(mut guard) = self.entries.lock() {
            Self::prune_locked(&mut guard, now, self.window);
            guard
                .iter()
                .fold(0_u64, |acc, (_, micros)| acc.saturating_add(*micros))
        } else {
            0
        }
    }

    /// Compare active-window spend against `cap_usd`.
    ///
    /// # Errors
    /// Returns [`BudgetExceeded`] when active-window spend strictly exceeds `cap_usd`.
    pub fn check_window_budget(&self, cap_usd: f64) -> Result<(), BudgetExceeded> {
        if !cap_usd.is_finite() || cap_usd < 0.0 {
            return Ok(());
        }
        let observed_micros = self.spent_micros_in_window();
        let cap_micros = (cap_usd * MICROS_PER_USD).round() as u64;
        if observed_micros > cap_micros {
            return Err(BudgetExceeded {
                observed_usd: observed_micros as f64 / MICROS_PER_USD,
                cap_usd,
            });
        }
        Ok(())
    }

    fn prune_locked(
        entries: &mut std::collections::VecDeque<(tokio::time::Instant, u64)>,
        now: tokio::time::Instant,
        window: std::time::Duration,
    ) {
        while let Some(&(ts, _)) = entries.front() {
            if now.saturating_duration_since(ts) >= window {
                entries.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn openai_and_anthropic_100k_90k_fixtures_normalize_identically() {
        let openai = OpenAiResponsesUsage {
            input_tokens: 100_000,
            output_tokens: 500,
            input_tokens_details: Some(OpenAiInputTokensDetails {
                cached_tokens: Some(90_000),
            }),
            cache_write_tokens: None,
        }
        .normalize();

        let anthropic = AnthropicMessagesUsage {
            input_tokens: 10_000,
            output_tokens: 500,
            cache_read_input_tokens: Some(90_000),
            cache_creation_input_tokens: Some(0),
        }
        .normalize();

        assert_eq!(openai.total_input_tokens, 100_000);
        assert_eq!(anthropic.total_input_tokens, 100_000);
        assert_eq!(openai.uncached_input_tokens, 10_000);
        assert_eq!(anthropic.uncached_input_tokens, 10_000);
        assert_eq!(openai.cache_read_tokens, Some(90_000));
        assert_eq!(anthropic.cache_read_tokens, Some(90_000));
        assert_eq!(openai.cache_write_tokens, None);
        assert_eq!(anthropic.cache_write_tokens, Some(0));

        let openai_ratio = openai.cache_hit_ratio().expect("openai ratio measured");
        let anthropic_ratio = anthropic
            .cache_hit_ratio()
            .expect("anthropic ratio measured");
        assert!((openai_ratio - 0.90).abs() < 1e-12);
        assert!((anthropic_ratio - 0.90).abs() < 1e-12);
        assert_eq!(openai.format_cache_hit_ratio(), "90.0%");
        assert_eq!(anthropic.format_cache_hit_ratio(), "90.0%");
    }

    #[test]
    fn missing_cache_fields_remain_none_and_render_not_measured() {
        let openai_missing = OpenAiResponsesUsage {
            input_tokens: 12_000,
            output_tokens: 300,
            input_tokens_details: None,
            cache_write_tokens: None,
        }
        .normalize();
        assert_eq!(openai_missing.total_input_tokens, 12_000);
        assert_eq!(openai_missing.uncached_input_tokens, 12_000);
        assert_eq!(openai_missing.cache_read_tokens, None);
        assert_eq!(openai_missing.cache_write_tokens, None);
        assert_eq!(openai_missing.cache_hit_ratio(), None);
        assert_eq!(openai_missing.format_cache_read(), NOT_MEASURED);
        assert_eq!(openai_missing.format_cache_write(), NOT_MEASURED);
        assert_eq!(openai_missing.format_cache_hit_ratio(), NOT_MEASURED);

        let anthropic_missing = AnthropicMessagesUsage {
            input_tokens: 12_000,
            output_tokens: 300,
            cache_read_input_tokens: None,
            cache_creation_input_tokens: None,
        }
        .normalize();
        assert_eq!(anthropic_missing.total_input_tokens, 12_000);
        assert_eq!(anthropic_missing.uncached_input_tokens, 12_000);
        assert_eq!(anthropic_missing.cache_read_tokens, None);
        assert_eq!(anthropic_missing.cache_write_tokens, None);
        assert_eq!(anthropic_missing.cache_hit_ratio(), None);
        assert_eq!(anthropic_missing.format_cache_read(), NOT_MEASURED);
        assert_eq!(anthropic_missing.format_cache_write(), NOT_MEASURED);

        let tracker = CostTracker::new();
        tracker.record_llm_call("legacy-model", 1000, 200, 0.01);
        let snap = tracker.snapshot();
        assert_eq!(snap.total_input_tokens, 1000);
        assert_eq!(snap.uncached_input_tokens, 1000);
        assert_eq!(snap.cache_read_tokens, None);
        assert_eq!(snap.cache_write_tokens, None);
        assert_eq!(snap.cache_hit_ratio(), None);
        assert_eq!(snap.format_cache_read(), NOT_MEASURED);
        assert_eq!(snap.format_cache_write(), NOT_MEASURED);
    }

    #[test]
    fn tracker_aggregates_normalized_usage_atomically() {
        let tracker = CostTracker::new();
        let u1 = OpenAiResponsesUsage {
            input_tokens: 100_000,
            output_tokens: 500,
            input_tokens_details: Some(OpenAiInputTokensDetails {
                cached_tokens: Some(90_000),
            }),
            cache_write_tokens: None,
        }
        .normalize();
        let u2 = AnthropicMessagesUsage {
            input_tokens: 10_000,
            output_tokens: 400,
            cache_read_input_tokens: Some(90_000),
            cache_creation_input_tokens: Some(5_000),
        }
        .normalize();

        tracker.record_normalized_usage("gpt-5", &u1, 0.05);
        tracker.record_normalized_usage("claude-sonnet", &u2, 0.04);

        let snap = tracker.snapshot();
        assert_eq!(snap.total_input_tokens, 205_000);
        assert_eq!(snap.total_tokens_in, 205_000);
        assert_eq!(snap.uncached_input_tokens, 20_000);
        assert_eq!(snap.cache_read_tokens, Some(180_000));
        assert_eq!(snap.cache_write_tokens, Some(5_000));
        assert_eq!(snap.output_tokens, 900);
        assert_eq!(snap.total_tokens_out, 900);
        assert_eq!(snap.cost_usd_micros, 90_000);
        assert_eq!(snap.total_cost_usd_micros, 90_000);
        assert_eq!(snap.total_calls, 2);
    }

    #[test]
    fn legacy_cost_snapshot_json_deserializes_with_unmeasured_cache() {
        let legacy_json = r#"{
            "total_tokens_in": 4200,
            "total_tokens_out": 800,
            "total_cost_usd_micros": 12500,
            "total_calls": 3
        }"#;
        let snap: CostSnapshot =
            serde_json::from_str(legacy_json).expect("legacy CostSnapshot JSON must deserialize");
        assert_eq!(snap.total_tokens_in, 4200);
        assert_eq!(snap.total_input_tokens, 4200);
        assert_eq!(snap.uncached_input_tokens, 4200);
        assert_eq!(snap.cache_read_tokens, None);
        assert_eq!(snap.cache_write_tokens, None);
        assert_eq!(snap.output_tokens, 800);
        assert_eq!(snap.total_tokens_out, 800);
        assert_eq!(snap.cost_usd_micros, 12_500);
        assert_eq!(snap.total_calls, 3);
        assert_eq!(snap.format_cache_read(), NOT_MEASURED);
    }
}
