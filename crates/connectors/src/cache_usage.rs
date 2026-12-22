//! Cross-provider cache-token accounting adapters (`OpenAI` Responses API vs
//! Anthropic Messages API).
//!
//! Normalizes raw provider usage payloads into
//! [`arcana_core::cost::NormalizedTokenUsage`]:
//!
//! - **`OpenAI` Responses API:** `input_tokens` already includes cached tokens
//!   (`input_tokens_details.cached_tokens`). Cached tokens are subtracted to
//!   derive `uncached_input_tokens` and are NEVER added back into
//!   `total_input_tokens`.
//! - **Anthropic Messages API:** `input_tokens` is strictly uncached; total
//!   input is `input_tokens + cache_read_input_tokens + cache_creation_input_tokens`.
//! - **Missing counters:** stay `None` (`NOT_MEASURED`), never coerced to `0`.

pub use arcana_core::cost::{
    AnthropicMessagesUsage, NormalizedTokenUsage, OpenAiInputTokensDetails, OpenAiResponsesUsage,
    NOT_MEASURED,
};

/// Normalize an `OpenAI` Responses API usage struct into
/// [`NormalizedTokenUsage`].
#[must_use]
pub fn normalize_openai_responses_usage(raw: &OpenAiResponsesUsage) -> NormalizedTokenUsage {
    raw.normalize()
}

/// Normalize an Anthropic Messages API usage struct into
/// [`NormalizedTokenUsage`].
#[must_use]
pub const fn normalize_anthropic_messages_usage(
    raw: &AnthropicMessagesUsage,
) -> NormalizedTokenUsage {
    raw.normalize()
}

/// Parse and normalize an `OpenAI` Responses API JSON `usage` object.
///
/// # Errors
///
/// Returns `serde_json::Error` if the payload does not match
/// [`OpenAiResponsesUsage`].
pub fn parse_openai_responses_usage_json(
    json: &str,
) -> Result<NormalizedTokenUsage, serde_json::Error> {
    let raw: OpenAiResponsesUsage = serde_json::from_str(json)?;
    Ok(raw.normalize())
}

/// Parse and normalize an Anthropic Messages API JSON `usage` object.
///
/// # Errors
///
/// Returns `serde_json::Error` if the payload does not match
/// [`AnthropicMessagesUsage`].
pub fn parse_anthropic_messages_usage_json(
    json: &str,
) -> Result<NormalizedTokenUsage, serde_json::Error> {
    let raw: AnthropicMessagesUsage = serde_json::from_str(json)?;
    Ok(raw.normalize())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn openai_and_anthropic_json_fixtures_normalize_to_identical_hit_ratio() {
        let openai_json = r#"{
            "input_tokens": 100000,
            "output_tokens": 1200,
            "input_tokens_details": {
                "cached_tokens": 90000
            }
        }"#;
        let anthropic_json = r#"{
            "input_tokens": 10000,
            "output_tokens": 1200,
            "cache_read_input_tokens": 90000,
            "cache_creation_input_tokens": 0
        }"#;

        let openai = parse_openai_responses_usage_json(openai_json).expect("openai fixture parses");
        let anthropic =
            parse_anthropic_messages_usage_json(anthropic_json).expect("anthropic fixture parses");

        assert_eq!(openai.total_input_tokens, 100_000);
        assert_eq!(anthropic.total_input_tokens, 100_000);
        assert_eq!(openai.uncached_input_tokens, 10_000);
        assert_eq!(anthropic.uncached_input_tokens, 10_000);
        assert_eq!(openai.cache_read_tokens, Some(90_000));
        assert_eq!(anthropic.cache_read_tokens, Some(90_000));
        assert!((openai.cache_hit_ratio().unwrap() - 0.90).abs() < 1e-12);
        assert!((anthropic.cache_hit_ratio().unwrap() - 0.90).abs() < 1e-12);
    }

    #[test]
    fn missing_provider_cache_fields_never_coerce_to_zero() {
        let openai_json = r#"{"input_tokens": 5000, "output_tokens": 250}"#;
        let anthropic_json = r#"{"input_tokens": 5000, "output_tokens": 250}"#;

        let openai = parse_openai_responses_usage_json(openai_json).unwrap();
        let anthropic = parse_anthropic_messages_usage_json(anthropic_json).unwrap();

        assert_eq!(openai.cache_read_tokens, None);
        assert_eq!(openai.cache_write_tokens, None);
        assert_eq!(openai.cache_hit_ratio(), None);
        assert_eq!(openai.format_cache_read(), NOT_MEASURED);
        assert_eq!(openai.format_cache_write(), NOT_MEASURED);
        assert_eq!(openai.format_cache_hit_ratio(), NOT_MEASURED);

        assert_eq!(anthropic.cache_read_tokens, None);
        assert_eq!(anthropic.cache_write_tokens, None);
        assert_eq!(anthropic.cache_hit_ratio(), None);
        assert_eq!(anthropic.format_cache_read(), NOT_MEASURED);
        assert_eq!(anthropic.format_cache_write(), NOT_MEASURED);
        assert_eq!(anthropic.format_cache_hit_ratio(), NOT_MEASURED);
    }
}
