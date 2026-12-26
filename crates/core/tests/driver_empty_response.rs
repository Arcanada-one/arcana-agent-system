//! Empty, blank, and filtered model replies must never terminate a run as
//! `TerminalReason::Completed`, whether `require_action` is `false` or `true`.
//!
//! Offline stand-in tests only: no live model or network call is made.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::doc_markdown
)]

mod common;

use std::sync::Arc;

use arcana_core::agent_loop::{
    interpret, AssistantAction, Driver, DriverConfig, RunOutput, TerminalReason,
};
use arcana_core::connector::ConnectorResponse;
use arcana_core::cost::CostTracker;
use arcana_core::hooks::HookChain;
use arcana_core::tool::ToolDispatcher;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use common::{tool_call_result, EchoTool, ScriptedConnector};

fn wire_response(result: &str, finish_field: Option<(&str, &str)>) -> ConnectorResponse {
    let mut payload = json!({
        "id": "scripted-empty-test",
        "connector": "scripted",
        "model": "test-model",
        "result": result,
        "usage": {
            "inputTokens": 3,
            "outputTokens": 0,
            "totalTokens": 3,
            "costUsd": 0.0
        },
        "latencyMs": 1,
        "status": "success"
    });
    if let Some((field, reason)) = finish_field {
        payload[field] = json!(reason);
    }
    serde_json::from_value(payload).expect("deserialize wire ConnectorResponse")
}

async fn run_single_reply(resp: ConnectorResponse) -> (RunOutput, TempDir) {
    let connector = ScriptedConnector::new(vec![resp]);
    let cost = Arc::new(CostTracker::new());
    let (executor, audit_dir) = common::test_executor(
        ToolDispatcher::new(),
        common::allow_cascade(),
        HookChain::new(),
    );
    let mut config = DriverConfig::new("scripted");
    config.require_action = false;
    let driver = Driver::new(
        &connector,
        &executor,
        cost,
        CancellationToken::new(),
        config,
    );
    let out = driver.run("answer concisely").await;
    (out, audit_dir)
}

fn empty_response_events(dir: &TempDir) -> Vec<Value> {
    let raw = std::fs::read_to_string(dir.path().join("audit.log")).expect("read audit log");
    raw.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit record is JSON"))
        .filter(|record| {
            record.get("phase").and_then(Value::as_str) == Some("run")
                && record.get("kind").and_then(Value::as_str) == Some("empty_response")
        })
        .collect()
}

#[tokio::test]
async fn empty_model_answer_ends_as_empty_response() {
    let (out, audit_dir) = run_single_reply(wire_response("", None)).await;
    assert_eq!(out.reason, TerminalReason::EmptyResponse);
    assert!(!out.reason.is_success());
    assert!(out.final_text.is_none());
    assert_eq!(out.finish_reason, None);
    let detail = out
        .terminal_detail
        .as_deref()
        .expect("empty reply must set terminal_detail");
    assert!(detail.contains("empty"), "{detail}");
    assert!(detail.contains("no finish_reason reported"), "{detail}");

    let events = empty_response_events(&audit_dir);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["fields"]["finish_reason"], Value::Null);
    assert_eq!(events[0]["fields"]["blank"], false);
    assert_eq!(events[0]["fields"]["result_bytes"], 0);
}

#[tokio::test]
async fn blank_whitespace_model_answer_ends_as_empty_response() {
    let (out, audit_dir) = run_single_reply(wire_response("   \n\t  ", None)).await;
    assert_eq!(out.reason, TerminalReason::EmptyResponse);
    assert!(!out.reason.is_success());
    assert!(out.final_text.is_none());
    assert_eq!(out.finish_reason, None);
    let detail = out
        .terminal_detail
        .as_deref()
        .expect("blank reply must set terminal_detail");
    assert!(detail.contains("whitespace-only"), "{detail}");
    assert!(detail.contains("no finish_reason reported"), "{detail}");

    let events = empty_response_events(&audit_dir);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["fields"]["finish_reason"], Value::Null);
    assert_eq!(events[0]["fields"]["blank"], true);
    assert_eq!(events[0]["fields"]["result_bytes"], 7);
}

#[tokio::test]
async fn filtered_model_answer_ends_as_empty_response_and_carries_stop_reason() {
    for (field, reason) in [
        ("finishReason", "content_filter"),
        ("finish_reason", "safety"),
        ("stop_reason", "content_filter"),
    ] {
        let (out, audit_dir) = run_single_reply(wire_response("", Some((field, reason)))).await;
        assert_eq!(out.reason, TerminalReason::EmptyResponse, "{field}");
        assert!(!out.reason.is_success());
        assert!(out.final_text.is_none());
        assert_eq!(out.finish_reason.as_deref(), Some(reason), "{field}");

        let detail = out
            .terminal_detail
            .as_deref()
            .expect("filtered reply must set terminal_detail");
        assert!(
            detail.contains(reason),
            "terminal_detail must carry stop reason `{reason}`, got: {detail}"
        );

        let events = empty_response_events(&audit_dir);
        assert_eq!(events.len(), 1, "{field}");
        assert_eq!(events[0]["fields"]["finish_reason"], reason, "{field}");
    }
}

#[tokio::test]
async fn normal_short_model_answer_completes_and_carries_finish_reason() {
    let (out, audit_dir) =
        run_single_reply(wire_response("OK", Some(("finishReason", "stop")))).await;
    assert_eq!(out.reason, TerminalReason::Completed);
    assert!(out.reason.is_success());
    assert_eq!(out.final_text.as_deref(), Some("OK"));
    assert_eq!(out.finish_reason.as_deref(), Some("stop"));
    assert_eq!(
        empty_response_events(&audit_dir),
        [] as [serde_json::Value; 0]
    );
}

#[tokio::test]
async fn empty_reply_after_tool_call_with_require_action_still_fails() {
    let mut dispatcher = ToolDispatcher::new();
    dispatcher
        .register(Arc::new(EchoTool))
        .expect("register echo");
    let connector = ScriptedConnector::new(vec![
        wire_response(
            &tool_call_result("echo", json!({"text": "hi"})),
            Some(("finishReason", "tool_calls")),
        ),
        wire_response("  \n ", Some(("finishReason", "content_filter"))),
    ]);
    let cost = Arc::new(CostTracker::new());
    let (executor, _audit_dir) =
        common::test_executor(dispatcher, common::allow_cascade(), HookChain::new());
    let mut config = DriverConfig::new("scripted");
    config.require_action = true;
    let driver = Driver::new(
        &connector,
        &executor,
        cost,
        CancellationToken::new(),
        config,
    );
    let out = driver.run("echo then answer").await;

    assert_eq!(out.reason, TerminalReason::EmptyResponse);
    assert!(!out.reason.is_success());
    assert_eq!(out.tool_calls, 1);
    assert!(out.final_text.is_none());
    assert_eq!(out.finish_reason.as_deref(), Some("content_filter"));
}

#[test]
fn interpret_classifies_empty_blank_filtered_and_short_replies() {
    assert_eq!(
        interpret(&wire_response("", None)),
        AssistantAction::Empty {
            finish_reason: None,
        }
    );
    assert_eq!(
        interpret(&wire_response(" \t\r\n ", Some(("finishReason", "  ")))),
        AssistantAction::Empty {
            finish_reason: None,
        }
    );
    assert_eq!(
        interpret(&wire_response("", Some(("finishReason", "content_filter")))),
        AssistantAction::Empty {
            finish_reason: Some("content_filter".to_owned()),
        }
    );
    assert_eq!(
        interpret(&wire_response("OK", Some(("finishReason", "stop")))),
        AssistantAction::Final {
            text: "OK".to_owned(),
        }
    );
}
