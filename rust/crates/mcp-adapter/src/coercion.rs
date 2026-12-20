//! Argument coercion matching Python FastMCP / Pydantic validation (`C-MCP-9`).

use serde_json::{Map, Value};

#[derive(Clone, Debug, PartialEq)]
pub struct RecallArgs {
    pub query: String,
    pub memory_type: Option<String>,
    pub top_k: usize,
    pub filters: Option<Map<String, Value>>,
    pub include_auto: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RememberArgs {
    pub content: String,
    pub memory_type: String,
    pub tags: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestArgs {
    pub document: String,
    pub dataset: String,
    pub doc_key: Option<String>,
    pub tags: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviseArgs {
    pub id: String,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgetArgs {
    pub id: Option<String>,
    pub dataset: Option<String>,
    pub doc_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetArgs {
    pub id: String,
    pub include_chain: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BrowseArgs {
    pub memory_type: Option<String>,
    pub filters: Option<Map<String, Value>>,
    pub sort: String,
    pub limit: usize,
}

fn as_object(args: Option<&Value>) -> Result<&Map<String, Value>, String> {
    match args {
        None => Ok(EMPTY_MAP.get_or_init(Map::new)),
        Some(Value::Object(map)) => Ok(map),
        Some(_) => Err("arguments must be a JSON object".to_owned()),
    }
}

static EMPTY_MAP: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();

fn req_string(map: &Map<String, Value>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Null) | None => Err(format!("missing required string argument '{key}'")),
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn opt_string(map: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("argument '{key}' must be a string or null")),
    }
}

fn default_string(map: &Map<String, Value>, key: &str, default: &str) -> Result<String, String> {
    match map.get(key) {
        None => Ok(default.to_owned()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn coerce_i64(val: &Value, key: &str) -> Result<i64, String> {
    match val {
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| format!("argument '{key}' must be an integer")),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("argument '{key}' must be a valid integer")),
        _ => Err(format!("argument '{key}' must be a valid integer")),
    }
}

fn default_usize(map: &Map<String, Value>, key: &str, default: usize) -> Result<usize, String> {
    match map.get(key) {
        None => Ok(default),
        Some(v) => {
            let n = coerce_i64(v, key)?;
            usize::try_from(n).map_err(|_| format!("argument '{key}' must be non-negative"))
        }
    }
}

fn default_bool(map: &Map<String, Value>, key: &str, default: bool) -> Result<bool, String> {
    match map.get(key) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" | "t" | "y" => Ok(true),
            "false" | "0" | "no" | "off" | "f" | "n" => Ok(false),
            _ => Err(format!("argument '{key}' must be a boolean")),
        },
        Some(Value::Number(n)) => match n.as_i64() {
            Some(1) => Ok(true),
            Some(0) => Ok(false),
            _ => Err(format!("argument '{key}' must be a boolean")),
        },
        Some(_) => Err(format!("argument '{key}' must be a boolean")),
    }
}

fn opt_map(map: &Map<String, Value>, key: &str) -> Result<Option<Map<String, Value>>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m.clone())),
        Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
            Ok(Value::Object(m)) => Ok(Some(m)),
            _ => Err(format!("argument '{key}' must be a JSON object")),
        },
        Some(_) => Err(format!("argument '{key}' must be an object or null")),
    }
}

fn value_to_tag_string(v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err("tag items must be scalar values".to_owned()),
    }
}

fn opt_string_list(map: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(value_to_tag_string)
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
            Ok(Value::Array(arr)) => arr
                .iter()
                .map(value_to_tag_string)
                .collect::<Result<Vec<_>, _>>()
                .map(Some),
            _ => Err(format!("argument '{key}' must be a JSON array")),
        },
        Some(_) => Err(format!("argument '{key}' must be an array or null")),
    }
}

pub fn parse_recall(args: Option<&Value>) -> Result<RecallArgs, String> {
    let map = as_object(args)?;
    Ok(RecallArgs {
        query: req_string(map, "query")?,
        memory_type: opt_string(map, "type")?,
        top_k: default_usize(map, "top_k", 10)?,
        filters: opt_map(map, "filters")?,
        include_auto: default_bool(map, "include_auto", true)?,
    })
}

pub fn parse_remember(args: Option<&Value>) -> Result<RememberArgs, String> {
    let map = as_object(args)?;
    Ok(RememberArgs {
        content: req_string(map, "content")?,
        memory_type: default_string(map, "type", "auto")?,
        tags: opt_string_list(map, "tags")?,
    })
}

pub fn parse_ingest(args: Option<&Value>) -> Result<IngestArgs, String> {
    let map = as_object(args)?;
    Ok(IngestArgs {
        document: req_string(map, "document")?,
        dataset: req_string(map, "dataset")?,
        doc_key: opt_string(map, "doc_key")?,
        tags: opt_string_list(map, "tags")?,
    })
}

pub fn parse_revise(args: Option<&Value>) -> Result<ReviseArgs, String> {
    let map = as_object(args)?;
    Ok(ReviseArgs {
        id: req_string(map, "id")?,
        content: req_string(map, "content")?,
    })
}

pub fn parse_forget(args: Option<&Value>) -> Result<ForgetArgs, String> {
    let map = as_object(args)?;
    Ok(ForgetArgs {
        id: opt_string(map, "id")?,
        dataset: opt_string(map, "dataset")?,
        doc_key: opt_string(map, "doc_key")?,
    })
}

pub fn parse_get(args: Option<&Value>) -> Result<GetArgs, String> {
    let map = as_object(args)?;
    Ok(GetArgs {
        id: req_string(map, "id")?,
        include_chain: default_bool(map, "include_chain", false)?,
    })
}

pub fn parse_browse(args: Option<&Value>) -> Result<BrowseArgs, String> {
    let map = as_object(args)?;
    Ok(BrowseArgs {
        memory_type: opt_string(map, "type")?,
        filters: opt_map(map, "filters")?,
        sort: default_string(map, "sort", "written_at:desc")?,
        limit: default_usize(map, "limit", 50)?,
    })
}

pub fn parse_memory_stats(args: Option<&Value>) -> Result<(), String> {
    let _ = as_object(args)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recall_coerces_strings_and_null_filters() {
        let parsed = parse_recall(Some(&json!({
            "query": "tea",
            "top_k": "3",
            "filters": "{\"tags\": \"todo\"}",
            "include_auto": "false",
            "type": null
        })))
        .unwrap();
        assert_eq!(parsed.query, "tea");
        assert_eq!(parsed.top_k, 3);
        assert_eq!(parsed.memory_type, None);
        assert!(!parsed.include_auto);
        assert_eq!(
            parsed.filters.unwrap().get("tags"),
            Some(&Value::String("todo".to_owned()))
        );

        let null_filters = parse_recall(Some(&json!({
            "query": "tea",
            "filters": null
        })))
        .unwrap();
        assert_eq!(null_filters.filters, None);
    }

    #[test]
    fn recall_rejects_float_string_and_null_top_k() {
        assert!(parse_recall(Some(&json!({"query": "tea", "top_k": "3.5"}))).is_err());
        assert!(parse_recall(Some(&json!({"query": "tea", "top_k": null}))).is_err());
    }

    #[test]
    fn remember_coerces_tags_json_string() {
        let parsed = parse_remember(Some(&json!({
            "content": "hello",
            "tags": "[\"a\", \"b\"]"
        })))
        .unwrap();
        assert_eq!(parsed.memory_type, "auto");
        assert_eq!(parsed.tags, Some(vec!["a".to_owned(), "b".to_owned()]));
    }
}
