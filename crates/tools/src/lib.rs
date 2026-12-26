//! Built-in tools for the arcana agent.
//!
//! Each tool implements the `arcana_core::Tool` trait and is dispatched
//! through `ToolDispatcher`. The set is intentionally minimal in Phase 1:
//! filesystem I/O (Read, Write, Edit), text search (Grep), shell execution
//! (Bash), HTTP fetch (`WebFetch`), and ecosystem knowledge-base search
//! (`ArcanaSearch`, backed by Scrutator). All tools declare a JSON Schema
//! for input; the schema layer of the permission cascade validates against
//! it before dispatch.

pub mod arcana_search;
pub mod bash;
pub mod edit;
pub mod grep;
pub mod model_call;
pub mod path_guard;
pub mod read;
pub mod seams;
pub mod webfetch;
pub mod write;

use std::sync::Arc;

use arcana_core::prompt_prefix::{sort_tool_schemas, ToolSchemaEntry};
use arcana_core::tool::Tool;

/// Return canonically sorted [`ToolSchemaEntry`] descriptors for the supplied
/// tools so Zone 1 prompt prefixes stay byte-identical regardless of
/// registration order.
#[must_use]
pub fn canonical_tool_schemas(tools: &[Arc<dyn Tool>]) -> Vec<ToolSchemaEntry> {
    let entries = tools
        .iter()
        .map(|tool| ToolSchemaEntry::from_tool(tool.as_ref()))
        .collect();
    sort_tool_schemas(entries)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use arcana_core::permission::rule::ToolRuleSet;
    use arcana_core::prompt_prefix::{TwoZonePromptBuilder, VolatileTail};
    use arcana_core::tool::Tool;

    use crate::bash::BashTool;
    use crate::canonical_tool_schemas;
    use crate::edit::EditTool;
    use crate::grep::GrepTool;
    use crate::read::ReadTool;
    use crate::write::WriteTool;

    #[test]
    fn core_tools_produce_byte_identical_zone1_sha256_regardless_of_order_or_task_id() {
        let rules = Arc::new(ToolRuleSet::default());
        let order_a: Vec<Arc<dyn Tool>> = vec![
            Arc::new(WriteTool::new(Arc::clone(&rules))),
            Arc::new(ReadTool::new(Arc::clone(&rules))),
            Arc::new(GrepTool::new()),
            Arc::new(EditTool::new(Arc::clone(&rules))),
            Arc::new(BashTool::new()),
        ];
        let order_b: Vec<Arc<dyn Tool>> = vec![
            Arc::new(BashTool::new()),
            Arc::new(EditTool::new(Arc::clone(&rules))),
            Arc::new(GrepTool::new()),
            Arc::new(ReadTool::new(Arc::clone(&rules))),
            Arc::new(WriteTool::new(rules)),
        ];

        let schemas_a = canonical_tool_schemas(&order_a);
        let schemas_b = canonical_tool_schemas(&order_b);
        assert_eq!(schemas_a, schemas_b);
        let names: Vec<&str> = schemas_a.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["bash", "edit", "grep", "read", "write"]);

        let prompt_a = TwoZonePromptBuilder::new("Static core system instructions.")
            .with_tool_schemas(schemas_a)
            .with_volatile_tail(VolatileTail {
                task_id: Some("task-alpha".to_owned()),
                timestamp_rfc3339: Some("2026-12-22T09:00:00Z".to_owned()),
                turn_counter: Some(1),
                ..VolatileTail::default()
            })
            .build()
            .expect("prompt A builds");

        let prompt_b = TwoZonePromptBuilder::new("Static core system instructions.")
            .with_tool_schemas(schemas_b)
            .with_volatile_tail(VolatileTail {
                task_id: Some("task-beta".to_owned()),
                timestamp_rfc3339: Some("2026-12-22T18:30:00Z".to_owned()),
                turn_counter: Some(9),
                ..VolatileTail::default()
            })
            .build()
            .expect("prompt B builds");

        assert_eq!(prompt_a.zone1_sha256(), prompt_b.zone1_sha256());
        assert_eq!(prompt_a.zone1_prefix(), prompt_b.zone1_prefix());
        assert_eq!(prompt_a.prompt_cache_key(), prompt_b.prompt_cache_key());
        assert!(prompt_a.verify_prefix_invariant(&prompt_b).is_ok());
    }
}
