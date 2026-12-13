//! Minimal implementation of the MCP protocol (JSON-RPC 2.0) with the Teams tools.
//! Shared by the HTTP and stdio transports.

use std::sync::{Arc, Mutex};

use base64::Engine;
use breviteams::{Scope, Vault, graph::Graph, tools};
use serde_json::{Value, json};

pub const SUPPORTED_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "BreviTeams reads and sends Microsoft Teams messages as the user, \
with Graph's delegated permissions: only what the user can see and do in Teams. You don't need \
to install anything: everything is done with these tools. The tools offered depend on the permissions of \
the user's Entra app: find chats with list_chats (people with find_people, teams and channels \
with list_teams), read with read_messages (and search_messages, when offered), and write with send_message \
(Markdown, HTML or Adaptive Cards, mentions, images and files), edit_message, delete_message and \
react, when they're offered. Only send what the user asked for: messages go out in their name.";

#[derive(Clone)]
pub struct McpHandler {
    pub vault: Arc<Mutex<Vault>>,
    graph: Arc<Graph>,
    /// stdio on the server itself: tools may read files there by path.
    local: bool,
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error(id: &Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

fn tool_text(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

impl McpHandler {
    pub fn new(vault: Vault, local: bool) -> Self {
        let vault = Arc::new(Mutex::new(vault));
        Self {
            graph: Arc::new(Graph::new(vault.clone())),
            vault,
            local,
        }
    }

    /// Handles a message (or batch). Returns `None` if there is no response
    /// (notifications).
    pub fn handle(&self, msg: Value, scope: Scope) -> Option<Value> {
        if let Value::Array(items) = msg {
            let out: Vec<Value> = items
                .into_iter()
                .filter_map(|m| self.handle_one(m, scope))
                .collect();
            return if out.is_empty() {
                None
            } else {
                Some(Value::Array(out))
            };
        }
        self.handle_one(msg, scope)
    }

    fn handle_one(&self, msg: Value, scope: Scope) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or_default()
            .to_string();
        let Some(id) = id else {
            // Notification (e.g. notifications/initialized) or response: no reply.
            return None;
        };
        if method.is_empty() {
            return Some(rpc_error(&id, -32600, "invalid request"));
        }
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        Some(match method.as_str() {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let version = if SUPPORTED_VERSIONS.contains(&requested) {
                    requested
                } else {
                    SUPPORTED_VERSIONS[0]
                };
                rpc_result(
                    &id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {"name": "breviteams", "title": "BreviTeams", "version": env!("CARGO_PKG_VERSION")},
                        "instructions": INSTRUCTIONS
                    }),
                )
            }
            "ping" => rpc_result(&id, json!({})),
            "tools/list" => {
                let granted = self.graph.session().map(|s| s.scopes).unwrap_or_default();
                rpc_result(
                    &id,
                    json!({"tools": tools::definitions(scope.can_write(), &granted)}),
                )
            }
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                rpc_result(&id, self.call_tool(name, &args, scope))
            }
            "resources/list" => rpc_result(&id, json!({"resources": []})),
            "prompts/list" => rpc_result(&id, json!({"prompts": []})),
            _ => rpc_error(&id, -32601, format!("method not supported: {method}")),
        })
    }

    fn call_tool(&self, name: &str, args: &Value, scope: Scope) -> Value {
        let cx = tools::Context {
            local: self.local,
            can_write: scope.can_write(),
        };
        match tools::call(&self.graph, name, args, cx) {
            Ok(out) => {
                let mut result = tool_text(
                    serde_json::to_string_pretty(&out.value).unwrap_or_default(),
                    false,
                );
                if let Some((name, mime, bytes)) = out.file {
                    let data = base64::engine::general_purpose::STANDARD.encode(bytes);
                    result["content"].as_array_mut().expect("content").push(
                        if mime.starts_with("image/") {
                            json!({"type": "image", "data": data, "mimeType": mime})
                        } else {
                            json!({"type": "resource", "resource": {
                                "uri": format!("file:///{}", tools::seg(&name)),
                                "mimeType": mime, "blob": data}})
                        },
                    );
                }
                result["structuredContent"] = out.value;
                result
            }
            Err(e) => tool_text(e.to_string(), true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use breviteams::crypto::KdfParams;

    pub fn handler() -> (tempfile::TempDir, McpHandler) {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::init_with_kdf(
            &dir.path().join("v.btv"),
            "pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        (dir, McpHandler::new(v, false))
    }

    fn call(h: &McpHandler, scope: Scope, name: &str, args: Value) -> Value {
        h.handle(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}),
            scope,
        )
        .unwrap()["result"]
            .clone()
    }

    #[test]
    fn flow() {
        let (_d, h) = handler();
        let init = h
            .handle(json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}), Scope::Read)
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        assert!(
            h.handle(
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                Scope::Read
            )
            .is_none()
        );
        let list = |scope| {
            h.handle(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}), scope)
                .unwrap()["result"]["tools"]
                .as_array()
                .unwrap()
                .len()
        };
        assert!(list(Scope::Read) < list(Scope::ReadWrite));
        // A read-only token can't send, even naming the tool.
        let r = call(
            &h,
            Scope::Read,
            "send_message",
            json!({"chat":"self","markdown":"hi"}),
        );
        assert_eq!(r["isError"], true);
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("read-only")
        );
        // Signed out: the tools say how to sign in.
        let r = call(&h, Scope::Read, "list_chats", json!({}));
        assert_eq!(r["isError"], true);
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("breviteams login")
        );
        // The style needs no Microsoft account.
        let r = call(
            &h,
            Scope::ReadWrite,
            "message_style",
            json!({"changes": {"accent": "#112233"}}),
        );
        assert_eq!(r["structuredContent"]["accent"], "#112233");
        let r = call(
            &h,
            Scope::Read,
            "message_style",
            json!({"changes": {"accent": "#000000"}}),
        );
        assert_eq!(r["isError"], true);
        let r = call(&h, Scope::Read, "message_style", json!({}));
        assert_eq!(r["structuredContent"]["accent"], "#112233");
        let r = call(&h, Scope::ReadWrite, "nope", json!({}));
        assert_eq!(r["isError"], true);
    }
}
