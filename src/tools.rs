//! The Teams operations, as MCP tools: their definitions and what they do. The MCP server
//! and `breviteams run` call the same code.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Map, Value, json};

use crate::card::{self, Style};
use crate::error::{Error, Result};
use crate::graph::{self, Graph};
use crate::images::{self, Image};
use crate::teams;

/// Bytes of one attached file (uploaded to OneDrive or SharePoint).
pub const MAX_FILE: usize = 25_000_000;
/// Files in one message.
pub const MAX_FILES: usize = 10;
/// Bytes of all the files of one message (the server's request limit fits them in base64).
pub const MAX_FILES_TOTAL: usize = 100_000_000;
/// Bytes a download returns to the agent.
pub const MAX_DOWNLOAD: u64 = 10_000_000;
/// The folder of the user's OneDrive where files sent to chats go, as Teams does.
const CHAT_FILES: &str = "Microsoft Teams Chat Files";

/// Where a tool runs: `local` (stdio or the CLI, on the server itself) may read files by
/// path; over HTTP an agent on another machine must send the bytes.
#[derive(Clone, Copy)]
pub struct Context {
    pub local: bool,
    pub can_write: bool,
}

/// What a tool returns: JSON, plus files the agent should see (images, documents).
pub struct Output {
    pub value: Value,
    pub file: Option<(String, String, Vec<u8>)>,
}

impl From<Value> for Output {
    fn from(value: Value) -> Self {
        Self { value, file: None }
    }
}

const PLACE: &str = "Where: `chat` (a chat id from list_chats, or \"self\" for your own notes), \
or `team` + `channel` (ids from list_teams).";

fn place_props() -> Value {
    json!({
        "chat": {"type": "string", "description": "Chat id, or \"self\" for your notes chat"},
        "team": {"type": "string", "description": "Team id (with `channel`)"},
        "channel": {"type": "string", "description": "Channel id (with `team`)"}
    })
}

fn with(mut base: Value, extra: Value) -> Value {
    if let (Some(b), Value::Object(e)) = (base.as_object_mut(), extra) {
        b.extend(e);
    }
    base
}

fn content_props() -> Value {
    json!({
        "markdown": {"type": "string", "description": "The message in Markdown: headings, **bold**, \
    _italics_, ~~strike~~, `code`, code blocks, lists, tables, quotes, links, {red:colored text} \
    (red, green, blue, orange, purple, gray…) and mentions as @[Display Name] or @[email]. Sent as a \
    styled card (see message_style) unless it mentions someone or carries images."},
        "html": {"type": "string", "description": "Raw Teams HTML instead of markdown (Teams keeps \
    b, i, u, s, a, p, br, ul, ol, li, h1-h3, pre, code, blockquote, table, span with color…)."},
        "card": {"description": "An Adaptive Card (JSON object, version ≤ 1.5) or a list of them, \
    sent with the message: any layout (ColumnSet, FactSet, Table, Image, Container styles, \
    backgroundImage…). Only Action.OpenUrl buttons work in messages sent by a person. Images may \
    point to an attached image as ../hostedContents/N/$value (N = 1, 2… in `images` order)."},
        "style": {"description": "Card style for this message only: fields to change on top of the \
    saved style (see message_style), or false for a plain message without card."},
        "images": {"type": "array", "maxItems": images::MAX_IMAGES, "description": "Images shown \
    inside the message (PNG, JPEG, GIF; 2.9 MB in total).", "items": {"type": "object", "properties": {
            "data": {"type": "string", "description": "Base64 bytes"},
            "path": {"type": "string", "description": "File path on the server (local only)"},
            "name": {"type": "string"}, "alt": {"type": "string"}}}},
        "files": {"type": "array", "maxItems": MAX_FILES, "description": "Files attached to the \
    message (any type, up to 25 MB each, 100 MB in total): uploaded to your OneDrive (chats, shared with the chat's \
    members) or to the channel's files (channels).", "items": {"type": "object", "properties": {
            "data": {"type": "string", "description": "Base64 bytes"},
            "path": {"type": "string", "description": "File path on the server (local only)"},
            "name": {"type": "string", "description": "File name, with extension"}},
            "required": ["name"]}},
        "importance": {"type": "string", "enum": ["normal", "high", "urgent"],
            "description": "urgent (chats only) notifies repeatedly"}
    })
}

/// The tools this token may use.
/// The tools a token may use (`can_write`) and the signed-in app's permissions allow (`granted`,
/// Microsoft's `scope` answer; empty when unknown, which allows them all).
pub fn definitions(can_write: bool, granted: &str) -> Vec<Value> {
    let ro = json!({"readOnlyHint": true});
    let mut t = vec![
        json!({"name": "whoami", "title": "Who am I",
            "description": "The Microsoft account BreviTeams acts as and the permissions it has.",
            "inputSchema": {"type": "object", "properties": {}}, "annotations": ro}),
        json!({"name": "list_chats", "title": "List chats",
            "description": "Your Teams chats (1:1, group, meeting), most recent first, with their \
members and last message. Filter by text in the topic, a member's name or email.",
            "inputSchema": {"type": "object", "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 30}}},
            "annotations": ro}),
        json!({"name": "read_messages", "title": "Read messages",
            "description": format!("Reads the latest messages of a chat or channel, oldest first: \
sender, time, text (cards included), mentions, reactions, quotes, images and files. In a channel, \
pass `message` to read that post's replies. {PLACE}"),
            "inputSchema": {"type": "object", "properties": with(place_props(), json!({
                "message": {"type": "string", "description": "Channel post whose replies to read"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
                "since": {"type": "string", "description": "Only messages changed after this ISO time"},
                "raw": {"type": "boolean", "description": "Graph's message objects as they are"}}))},
            "annotations": ro}),
        json!({"name": "search_messages", "title": "Search messages",
            "description": "Searches your Teams messages by text (Microsoft Search syntax, e.g. \
`budget from:ana`).",
            "inputSchema": {"type": "object", "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15}},
                "required": ["query"]},
            "annotations": ro}),
        json!({"name": "list_teams", "title": "List teams and channels",
            "description": "The teams you belong to; with `team`, that team's channels.",
            "inputSchema": {"type": "object", "properties": {"team": {"type": "string"}}},
            "annotations": ro}),
        json!({"name": "find_people", "title": "Find people",
            "description": "Finds people in your organization by name or email: their id, email \
and title, to start a chat or mention them.",
            "inputSchema": {"type": "object", "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}},
                "required": ["query"]},
            "annotations": ro}),
        json!({"name": "download_attachment", "title": "Download attachment",
            "description": format!("Downloads a file or image of a message (ids from \
read_messages), up to 10 MB. {PLACE}"),
            "inputSchema": {"type": "object", "properties": with(place_props(), json!({
                "message": {"type": "string"},
                "reply": {"type": "string", "description": "Reply id, for a channel reply"},
                "attachment": {"type": "string", "description": "Attachment or image id"}})),
                "required": ["message", "attachment"]},
            "annotations": ro}),
    ];
    if can_write {
        t.push(json!({"name": "send_message", "title": "Send message",
            "description": format!("Sends a Teams message as you. {PLACE} Or `to`: people's \
emails or ids, which opens (or reuses) the 1:1 chat, or creates a group chat for several. \
In a channel, `reply_to` answers a post and `subject` titles a new one; in a chat, `quote` \
replies quoting messages. Give `markdown`, `html` and/or `card`."),
            "inputSchema": {"type": "object", "properties": with(with(place_props(), json!({
                "to": {"type": "array", "items": {"type": "string"}, "description": "Emails or user ids"},
                "topic": {"type": "string", "description": "Name of a new group chat"},
                "reply_to": {"type": "string", "description": "Channel post to reply to"},
                "subject": {"type": "string", "description": "Title of a new channel post"},
                "quote": {"type": "array", "items": {"type": "string"}, "maxItems": 10,
                    "description": "Chat message ids to quote"}})), content_props())}}));
        t.push(json!({"name": "edit_message", "title": "Edit message",
            "description": format!("Replaces the content of one of your messages. {PLACE} \
`reply` for a channel reply."),
            "inputSchema": {"type": "object", "properties": with(with(place_props(), json!({
                "message": {"type": "string"},
                "reply": {"type": "string"}})), content_props()),
                "required": ["message"]},
            "annotations": {"idempotentHint": true}}));
        t.push(json!({"name": "delete_message", "title": "Delete message",
            "description": format!("Deletes one of your messages (`undo` brings it back). {PLACE}"),
            "inputSchema": {"type": "object", "properties": with(place_props(), json!({
                "message": {"type": "string"},
                "reply": {"type": "string"},
                "undo": {"type": "boolean"}})),
                "required": ["message"]},
            "annotations": {"destructiveHint": true}}));
        t.push(json!({"name": "react", "title": "React",
            "description": format!("Adds (or with `remove`, takes back) your reaction to a \
message: any emoji. {PLACE}"),
            "inputSchema": {"type": "object", "properties": with(place_props(), json!({
                "message": {"type": "string"},
                "reply": {"type": "string"},
                "emoji": {"type": "string", "description": "e.g. 👍 ❤️ 😂 🎉"},
                "remove": {"type": "boolean"}})),
                "required": ["message", "emoji"]},
            "annotations": {"idempotentHint": true}}));
        t.push(json!({"name": "message_style", "title": "Message style",
            "description": "Shows the default style of Markdown messages or, with `changes`, \
saves it. Fields: enabled, label, position (top|bottom), accent (#RRGGBB stripe), band \
(accent|emphasis|good|warning|attention|none), label_color (default|subtle|accent|good|warning|\
attention), icon, emoji, band_height (0 or 24-160), stripe_width (2-16), text_size and label_size \
(small|default|medium|large|extralarge). `reset` goes back to the defaults.",
            "inputSchema": {"type": "object", "properties": {
                "changes": {"type": "object"},
                "reset": {"type": "boolean"}}},
            "annotations": {"idempotentHint": true}}));
    } else {
        t.push(json!({"name": "message_style", "title": "Message style",
            "description": "Shows the default style of Markdown messages.",
            "inputSchema": {"type": "object", "properties": {}}, "annotations": ro}));
    }
    t.retain(|t| allowed(t["name"].as_str().unwrap_or_default(), granted));
    t
}

/// The delegated permissions a tool needs: every group, each met by any one of its permissions;
/// none for the ones that only use the vault or the user's own profile. Sub-features with more
/// needs (files, channels, starting chats) fail at call time with Microsoft's refusal and the
/// granted permissions.
/// shortcut: lists the usual permissions; a broader one not listed (Directory.*, Group.*)
/// hides the tool, so add it here if an app relies on it.
fn needs(tool: &str) -> &'static [&'static [&'static str]] {
    const READ: &[&str] = &[
        "ChatMessage.Read",
        "Chat.Read",
        "Chat.ReadWrite",
        "ChannelMessage.Read.All",
    ];
    const SEND: &[&str] = &["ChatMessage.Send", "Chat.ReadWrite", "ChannelMessage.Send"];
    match tool {
        "list_chats" => &[&["Chat.Read", "Chat.ReadWrite"]],
        "read_messages" | "download_attachment" => &[READ],
        // Microsoft Search reads chats and channels at once and refuses without both.
        "search_messages" => &[
            &["ChannelMessage.Read.All"],
            &["Chat.Read", "Chat.ReadWrite"],
        ],
        "list_teams" => &[&["Team.ReadBasic.All"]],
        "find_people" => &[&["User.ReadBasic.All", "User.Read.All"]],
        "send_message" | "react" => &[SEND],
        "edit_message" | "delete_message" => &[&["Chat.ReadWrite", "ChannelMessage.ReadWrite"]],
        _ => &[],
    }
}

/// Whether `granted` (space-separated, maybe as `https://graph.microsoft.com/Chat.Read`)
/// allows `tool`.
pub fn allowed(tool: &str, granted: &str) -> bool {
    granted.trim().is_empty() || missing(tool, granted).is_none()
}

/// The first group of permissions `tool` needs that `granted` doesn't meet.
fn missing(tool: &str, granted: &str) -> Option<&'static [&'static str]> {
    let has = |n: &str| {
        granted
            .split_whitespace()
            .any(|g| g.rsplit('/').next().unwrap_or(g).eq_ignore_ascii_case(n))
    };
    needs(tool)
        .iter()
        .copied()
        .find(|group| !group.iter().any(|n| has(n)))
}

/// Runs tool `name`.
pub fn call(graph: &Graph, name: &str, args: &Value, cx: Context) -> Result<Output> {
    let writes = matches!(
        name,
        "send_message" | "edit_message" | "delete_message" | "react"
    ) || (name == "message_style"
        && (args.get("changes").is_some() || flag(args, "reset")));
    if writes && !cx.can_write {
        return Err(Error::Invalid("this token is read-only".into()));
    }
    let granted = graph.session().map(|s| s.scopes).unwrap_or_default();
    if !allowed(name, &granted) {
        return Err(Error::Invalid(format!(
            "{name} needs one of these Microsoft Graph permissions, which your Entra app doesn't \
             have: {}. Whoever manages the app adds one to its registration and grants its \
             consent; BreviTeams picks it up when its token renews (or at the next \
             `breviteams login`)",
            missing(name, &granted).unwrap_or_default().join(", ")
        )));
    }
    run(graph, name, args, cx).map_err(|e| match e {
        Error::Graph {
            status: 403,
            path,
            message,
        } => Error::Graph {
            status: 403,
            path,
            message: if granted.is_empty() {
                message
            } else {
                format!(
                    "{message} (either you can't do this there, or your Entra app lacks the \
                     permission: it has {granted})"
                )
            },
        },
        e => e,
    })
}

fn run(graph: &Graph, name: &str, args: &Value, cx: Context) -> Result<Output> {
    Ok(match name {
        "whoami" => whoami(graph)?.into(),
        "list_chats" => list_chats(graph, args)?.into(),
        "read_messages" => read_messages(graph, args)?.into(),
        "search_messages" => search(graph, args)?.into(),
        "list_teams" => list_teams(graph, args)?.into(),
        "find_people" => find_people(graph, args)?.into(),
        "download_attachment" => return download(graph, args),
        "send_message" => send(graph, args, cx)?.into(),
        "edit_message" => edit(graph, args, cx)?.into(),
        "delete_message" => delete(graph, args)?.into(),
        "react" => react(graph, args)?.into(),
        "message_style" => style(graph, args)?.into(),
        _ => return Err(Error::Invalid(format!("unknown tool: {name}"))),
    })
}

// ----- Arguments -------------------------------------------------------------

fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn need<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    text(args, key).ok_or_else(|| Error::Invalid(format!("missing argument '{key}'")))
}

fn flag(args: &Value, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn limit(args: &Value, default: usize, max: usize) -> usize {
    args.get("limit")
        .and_then(Value::as_u64)
        .map_or(default, |n| (n as usize).clamp(1, max))
}

/// An id as one URL path segment: nothing in it can change the path or add a query.
pub fn seg(id: &str) -> String {
    id.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' | b'@' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A chat or a channel.
#[derive(Debug, PartialEq)]
enum Place {
    Chat(String),
    Channel { team: String, channel: String },
}

impl Place {
    fn from(args: &Value) -> Result<Self> {
        match (
            text(args, "chat"),
            text(args, "team"),
            text(args, "channel"),
        ) {
            (Some(chat), None, None) => Ok(Place::Chat(match chat {
                "self" | "me" | "notes" => "48:notes".into(),
                id => id.into(),
            })),
            (None, Some(team), Some(channel)) => Ok(Place::Channel {
                team: team.into(),
                channel: channel.into(),
            }),
            _ => Err(Error::Invalid(
                "say where: `chat`, or both `team` and `channel`".into(),
            )),
        }
    }

    /// The messages collection.
    fn messages(&self) -> String {
        match self {
            Place::Chat(id) => format!("chats/{}/messages", seg(id)),
            Place::Channel { team, channel } => {
                format!("teams/{}/channels/{}/messages", seg(team), seg(channel))
            }
        }
    }

    /// One message, or a reply to a channel post.
    fn message(&self, id: &str, reply: Option<&str>) -> Result<String> {
        let base = format!("{}/{}", self.messages(), seg(id));
        match (self, reply) {
            (_, None) => Ok(base),
            (Place::Channel { .. }, Some(r)) => Ok(format!("{base}/replies/{}", seg(r))),
            (Place::Chat(_), Some(_)) => Err(Error::Invalid(
                "`reply` is for channels; in a chat every message is top-level".into(),
            )),
        }
    }
}

// ----- Reading -----------------------------------------------------------------

fn whoami(graph: &Graph) -> Result<Value> {
    let s = graph.session()?;
    let me = graph.call(
        "GET",
        "me?$select=id,displayName,userPrincipalName,mail,jobTitle",
        None,
    )?;
    Ok(
        json!({"name": me["displayName"], "email": me["mail"], "upn": me["userPrincipalName"],
        "job_title": me["jobTitle"], "id": me["id"], "tenant": s.tenant, "permissions": s.scopes}),
    )
}

fn person(identity: &Value) -> Value {
    let who = if identity["user"].is_object() {
        &identity["user"]
    } else {
        &identity["application"]
    };
    who["displayName"]
        .as_str()
        .or(who["id"].as_str())
        .map_or(Value::Null, |s| json!(s))
}

fn list_chats(graph: &Graph, args: &Value) -> Result<Value> {
    let me = graph.session()?.user_id;
    let max = limit(args, 30, 200);
    let query = text(args, "query").map(str::to_lowercase);
    // A filter needs more chats to look through than it returns.
    let fetch = if query.is_some() { 500 } else { max };
    let chats = graph::collect(
        graph,
        "me/chats?$expand=members,lastMessagePreview&$orderby=lastMessagePreview/createdDateTime%20desc&$top=50",
        fetch,
    )?;
    let mut out = Vec::new();
    for c in chats {
        let members: Vec<Value> = c["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| m["userId"].as_str() != Some(me.as_str()))
            .map(|m| json!({"name": m["displayName"], "email": m["email"], "id": m["userId"]}))
            .collect();
        let topic = c["topic"].as_str().map(str::to_string).unwrap_or_else(|| {
            members
                .iter()
                .filter_map(|m| m["name"].as_str())
                .collect::<Vec<_>>()
                .join(", ")
        });
        if let Some(q) = &query {
            let hay = format!(
                "{topic} {}",
                serde_json::to_string(&members).unwrap_or_default()
            )
            .to_lowercase();
            if !hay.contains(q.as_str()) {
                continue;
            }
        }
        let last = &c["lastMessagePreview"];
        out.push(json!({
            "id": c["id"], "type": c["chatType"], "topic": topic, "members": members,
            "last": if last.is_object() { json!({"from": person(&last["from"]), "at": last["createdDateTime"],
                "text": teams::plain_text(last["body"]["content"].as_str().unwrap_or_default())}) } else { Value::Null },
            "url": c["webUrl"],
        }));
        if out.len() >= max {
            break;
        }
    }
    Ok(json!({"count": out.len(), "chats": out}))
}

/// The ids of the images inside a message's HTML (`…/hostedContents/{id}/$value`).
fn hosted_images(html: &str) -> Vec<String> {
    let re = regex::Regex::new(r"hostedContents/([^/\x22]+)/\$value").expect("fixed regex");
    let mut ids: Vec<String> = re.captures_iter(html).map(|c| c[1].to_string()).collect();
    ids.dedup();
    ids
}

/// A message as agents read it.
fn summarize(m: &Value, names: &std::collections::HashMap<String, String>) -> Value {
    let from = if m["from"]["user"]["id"].is_string() && m["from"]["user"]["displayName"].is_null()
    {
        m["from"]["user"]["id"]
            .as_str()
            .and_then(|id| names.get(id))
            .map_or_else(|| person(&m["from"]), |n| json!(n))
    } else {
        person(&m["from"])
    };
    let html = m["body"]["content"].as_str().unwrap_or_default();
    let mut out = json!({"id": m["id"], "at": m["createdDateTime"], "from": from});
    let o = out.as_object_mut().expect("object");
    if m["messageType"].as_str() != Some("message") {
        o.insert("type".into(), m["messageType"].clone());
        if let Some(event) = m["eventDetail"]["@odata.type"].as_str() {
            o.insert(
                "event".into(),
                json!(event.trim_start_matches("#microsoft.graph.")),
            );
        }
    }
    if m["deletedDateTime"].is_string() {
        o.insert("deleted".into(), json!(true));
        return out;
    }
    o.insert("text".into(), json!(card::message_text(m)));
    for (k, src) in [
        ("edited", "lastEditedDateTime"),
        ("subject", "subject"),
        ("reply_to", "replyToId"),
    ] {
        if !m[src].is_null() {
            o.insert(k.into(), m[src].clone());
        }
    }
    if m["importance"].as_str().is_some_and(|i| i != "normal") {
        o.insert("importance".into(), m["importance"].clone());
    }
    let mentions: Vec<Value> = m["mentions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|x| x["mentionText"].clone())
        .collect();
    if !mentions.is_empty() {
        o.insert("mentions".into(), json!(mentions));
    }
    let reactions: Vec<Value> = m["reactions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let by = r["user"]["user"]["id"].as_str().unwrap_or_default();
            json!({"emoji": r["displayName"].as_str().or(r["reactionType"].as_str()),
                "by": names.get(by).map_or_else(|| json!(by), |n| json!(n))})
        })
        .collect();
    if !reactions.is_empty() {
        o.insert("reactions".into(), json!(reactions));
    }
    let mut attachments = Vec::new();
    for a in m["attachments"].as_array().into_iter().flatten() {
        let kind = match a["contentType"].as_str().unwrap_or_default() {
            "reference" => "file",
            "messageReference" => "quote",
            "forwardedMessageReference" => "forward",
            card::CONTENT_TYPE => "card",
            other => other,
        };
        let mut item = json!({"id": a["id"], "kind": kind});
        match kind {
            "file" => {
                item["name"] = a["name"].clone();
                item["url"] = a["contentUrl"].clone();
            }
            "quote" | "forward" => {
                let c: Value = a["content"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_default();
                item["from"] = person(&c["messageSender"]);
                item["text"] = c["messagePreview"].clone();
            }
            "card" => {}
            _ => item["name"] = a["name"].clone(),
        }
        attachments.push(item);
    }
    for id in hosted_images(html) {
        attachments.push(json!({"id": id, "kind": "image"}));
    }
    if !attachments.is_empty() {
        o.insert("attachments".into(), json!(attachments));
    }
    out
}

/// Display names of a chat's members by user id (Graph leaves some senders unnamed).
fn chat_names(graph: &Graph, place: &Place) -> std::collections::HashMap<String, String> {
    let Place::Chat(id) = place else {
        return Default::default();
    };
    if id == "48:notes" {
        return Default::default();
    }
    graph::collect(graph, &format!("chats/{}/members", seg(id)), 500)
        .unwrap_or_default()
        .iter()
        .filter_map(|m| {
            Some((
                m["userId"].as_str()?.into(),
                m["displayName"].as_str()?.into(),
            ))
        })
        .collect()
}

fn read_messages(graph: &Graph, args: &Value) -> Result<Value> {
    let place = Place::from(args)?;
    let max = limit(args, 20, 200);
    let mut path = match (text(args, "message"), &place) {
        (Some(root), Place::Channel { .. }) => {
            format!("{}/{}/replies", place.messages(), seg(root))
        }
        (Some(_), Place::Chat(_)) => {
            return Err(Error::Invalid("`message` is for channel threads".into()));
        }
        (None, _) => place.messages(),
    };
    path.push_str(&format!("?$top={}", max.min(50)));
    if let Some(since) = text(args, "since") {
        let t = chrono::DateTime::parse_from_rfc3339(since).map_err(|_| {
            Error::Invalid("`since` is an ISO 8601 time, e.g. 2026-12-01T09:00:00Z".into())
        })?;
        if matches!(place, Place::Chat(_)) {
            path.push_str(&format!(
                "&$orderby=lastModifiedDateTime%20desc&$filter=lastModifiedDateTime%20gt%20{}",
                t.to_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
            ));
        }
    }
    let mut messages = graph::collect(graph, &path, max)?;
    if let Some(since) = text(args, "since") {
        messages.retain(|m| m["lastModifiedDateTime"].as_str().unwrap_or_default() > since);
    }
    messages.sort_by(|a, b| {
        a["createdDateTime"]
            .as_str()
            .cmp(&b["createdDateTime"].as_str())
    });
    if flag(args, "raw") {
        return Ok(json!({"count": messages.len(), "messages": messages}));
    }
    let names = chat_names(graph, &place);
    let out: Vec<Value> = messages.iter().map(|m| summarize(m, &names)).collect();
    Ok(json!({"count": out.len(), "messages": out}))
}

fn search(graph: &Graph, args: &Value) -> Result<Value> {
    let max = limit(args, 15, 50);
    let r = graph.call(
        "POST",
        "search/query",
        Some(json!({"requests": [{"entityTypes": ["chatMessage"],
            "query": {"queryString": need(args, "query")?}, "from": 0, "size": max}]})),
    )?;
    let hits: Vec<Value> = r["value"][0]["hitsContainers"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|c| c["hits"].as_array().cloned().unwrap_or_default())
        .map(|h| {
            let m = &h["resource"];
            json!({"id": m["id"], "chat": m["chatId"], "team": m["channelIdentity"]["teamId"],
                "channel": m["channelIdentity"]["channelId"], "at": m["createdDateTime"],
                "from": person(&m["from"]), "summary": teams::plain_text(h["summary"].as_str().unwrap_or_default()),
                "url": m["webLink"]})
        })
        .collect();
    Ok(json!({"count": hits.len(), "messages": hits}))
}

fn list_teams(graph: &Graph, args: &Value) -> Result<Value> {
    if let Some(team) = text(args, "team") {
        let channels = graph::collect(graph, &format!("teams/{}/channels", seg(team)), 1000)?;
        let out: Vec<Value> = channels
            .iter()
            .map(|c| {
                json!({"id": c["id"], "name": c["displayName"], "description": c["description"],
                "type": c["membershipType"], "url": c["webUrl"]})
            })
            .collect();
        return Ok(json!({"team": team, "channels": out}));
    }
    let teams = graph::collect(graph, "me/joinedTeams", 1000)?;
    let out: Vec<Value> = teams
        .iter()
        .map(|t| json!({"id": t["id"], "name": t["displayName"], "description": t["description"]}))
        .collect();
    Ok(json!({"count": out.len(), "teams": out}))
}

fn find_people(graph: &Graph, args: &Value) -> Result<Value> {
    let q = need(args, "query")?.replace(['"', '\\'], "");
    let search = format!("\"displayName:{q}\" OR \"mail:{q}\" OR \"userPrincipalName:{q}\"");
    let mut u = url::Url::parse("https://x/users").expect("fixed url");
    u.query_pairs_mut()
        .append_pair("$search", &search)
        .append_pair(
            "$select",
            "id,displayName,mail,userPrincipalName,jobTitle,department",
        )
        .append_pair("$top", &limit(args, 10, 50).to_string());
    let r = graph.get_with_headers(
        &format!("users?{}", u.query().unwrap_or_default()),
        &[("ConsistencyLevel", "eventual")],
    )?;
    let people: Vec<Value> = r["value"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            json!({"id": p["id"], "name": p["displayName"], "email": p["mail"],
            "upn": p["userPrincipalName"], "title": p["jobTitle"], "department": p["department"]})
        })
        .collect();
    Ok(json!({"count": people.len(), "people": people}))
}

/// The Graph path to download a shared file by its URL.
fn share_path(url: &str) -> String {
    format!(
        "shares/u!{}/driveItem/content",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url)
    )
}

fn download(graph: &Graph, args: &Value) -> Result<Output> {
    let place = Place::from(args)?;
    let path = place.message(need(args, "message")?, text(args, "reply"))?;
    let wanted = need(args, "attachment")?;
    let m = graph.call("GET", &path, None)?;
    let attachment = m["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["id"].as_str() == Some(wanted));
    let (name, source) = match attachment {
        Some(a) if a["contentType"] == "reference" => (
            a["name"].as_str().unwrap_or("file").to_string(),
            share_path(a["contentUrl"].as_str().unwrap_or_default()),
        ),
        Some(a) => {
            // A card or a quote: its content is already JSON.
            return Ok(json!({"id": wanted, "kind": a["contentType"], "content":
                a["content"].as_str().and_then(|c| serde_json::from_str::<Value>(c).ok())
                    .unwrap_or_else(|| a["content"].clone())})
            .into());
        }
        None if hosted_images(m["body"]["content"].as_str().unwrap_or_default())
            .iter()
            .any(|id| id == wanted) =>
        {
            (
                format!("image-{}", &wanted[..wanted.len().min(8)]),
                format!("{path}/hostedContents/{}/$value", seg(wanted)),
            )
        }
        None => return Err(Error::NotFound(wanted.into())),
    };
    let file = graph.download(&source, MAX_DOWNLOAD)?;
    let mime = file
        .content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    Ok(Output {
        value: json!({"name": name, "type": mime, "size": file.bytes.len()}),
        file: Some((name, mime, file.bytes)),
    })
}

// ----- Writing ------------------------------------------------------------------

/// Bytes given as an argument: `data` (base64) or, only locally, a `path`.
fn bytes_of(item: &Value, cx: Context, max: usize) -> Result<(String, Vec<u8>)> {
    let name = text(item, "name").map(str::to_string);
    let bytes =
        match (text(item, "data"), text(item, "path")) {
            (Some(data), None) => {
                let too_big =
                    || Error::Invalid(format!("a file is larger than {} MB", max / 1_000_000));
                if data.len() > max.div_ceil(3) * 4 + 4 {
                    return Err(too_big());
                }
                let bytes = B64
                    .decode(data.split_whitespace().collect::<String>())
                    .map_err(|_| Error::Invalid("`data` isn't valid base64".into()))?;
                if bytes.len() > max {
                    return Err(too_big());
                }
                bytes
            }
            (None, Some(path)) if cx.local => {
                let len = std::fs::metadata(path)?.len();
                if len > max as u64 {
                    return Err(Error::Invalid(format!(
                        "{path} is larger than {} MB",
                        max / 1_000_000
                    )));
                }
                std::fs::read(path)?
            }
            (None, Some(_)) => return Err(Error::Invalid(
                "`path` only works on the server itself; send the file's bytes in `data` (base64)"
                    .into(),
            )),
            _ => {
                return Err(Error::Invalid(
                    "each file needs `data` (base64) or `path`".into(),
                ));
            }
        };
    let name = name
        .or_else(|| {
            text(item, "path").and_then(|p| {
                std::path::Path::new(p)
                    .file_name()?
                    .to_str()
                    .map(str::to_string)
            })
        })
        .unwrap_or_else(|| "file".into());
    Ok((name, bytes))
}

/// The images of a message: hosted contents shown inside it.
fn images_of(args: &Value, cx: Context) -> Result<Vec<Image>> {
    let refusal = |e: images::ImageRefusal| Error::Invalid(e.to_string());
    images::from_list(args.get("images"), |item| {
        if !cx.local && item.get("path").is_some() {
            return Err(images::ImageRefusal::Invalid);
        }
        images::from_argument(item)
    })
    .map_err(|e| match e {
        images::ImageRefusal::Invalid if !cx.local => Error::Invalid(
            "each image needs `data` (base64); `path` only works on the server itself".into(),
        ),
        e => refusal(e),
    })
}

/// A file name safe for OneDrive and SharePoint.
fn file_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if "\"*:<>?/\\|#%".contains(c) || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let clean = clean.trim().trim_matches('.').to_string();
    if clean.is_empty() {
        "file".into()
    } else {
        clean.chars().take(200).collect()
    }
}

/// Uploads a file where Teams keeps a conversation's files and returns its attachment.
fn upload(
    graph: &Graph,
    place: &Place,
    name: &str,
    bytes: Vec<u8>,
    members: &[Value],
) -> Result<Value> {
    let name = file_name(name);
    let folder = match place {
        Place::Chat(_) => format!("me/drive/root:/{}", seg_path(CHAT_FILES)),
        Place::Channel { team, channel } => {
            let f = graph.call(
                "GET",
                &format!("teams/{}/channels/{}/filesFolder", seg(team), seg(channel)),
                None,
            )?;
            format!(
                "drives/{}/items/{}:",
                seg(f["parentReference"]["driveId"].as_str().unwrap_or_default()),
                seg(f["id"].as_str().unwrap_or_default())
            )
        }
    };
    let item = graph.put_bytes(
        &format!(
            "{folder}/{}:/content?@microsoft.graph.conflictBehavior=rename",
            seg(&name)
        ),
        bytes,
        "application/octet-stream",
    )?;
    let drive = item["parentReference"]["driveId"]
        .as_str()
        .unwrap_or_default();
    let id = item["id"].as_str().unwrap_or_default();
    let item_path = format!("drives/{}/items/{}", seg(drive), seg(id));
    // In a chat, its members get read access, as when Teams attaches a file.
    let me = graph.session()?.user_id;
    let emails: Vec<Value> = members
        .iter()
        .filter(|m| m["userId"].as_str() != Some(me.as_str()))
        .filter_map(|m| m["email"].as_str())
        .filter(|e| !e.is_empty())
        .map(|e| json!({"email": e}))
        .collect();
    if !emails.is_empty() {
        graph.call(
            "POST",
            &format!("{item_path}/invite"),
            Some(
                json!({"recipients": emails, "requireSignIn": true, "sendInvitation": false,
                "roles": ["read"]}),
            ),
        )?;
    }
    let meta = graph.call(
        "GET",
        &format!("{item_path}?$select=eTag,webDavUrl,name"),
        None,
    )?;
    // The eTag holds the item's GUID: `"{GUID},1"`.
    let guid = meta["eTag"]
        .as_str()
        .and_then(|e| e.split(['{', '}']).nth(1))
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    Ok(json!({"id": guid, "contentType": "reference",
        "contentUrl": meta["webDavUrl"], "name": meta["name"]}))
}

/// A path for `root:/…:` with each part encoded.
fn seg_path(path: &str) -> String {
    path.split('/').map(seg).collect::<Vec<_>>().join("/")
}

/// The members of a chat (for mentions and file sharing); none for the notes chat.
fn members(graph: &Graph, place: &Place) -> Result<Vec<Value>> {
    match place {
        Place::Chat(id) if id != "48:notes" => {
            graph::collect(graph, &format!("chats/{}/members", seg(id)), 500)
        }
        _ => Ok(Vec::new()),
    }
}

/// Who `@[name]` mentions: a chat member by name or email, or anyone by email.
fn mention_target(graph: &Graph, members: &[Value], name: &str) -> Result<(String, String)> {
    let n = name.trim().to_lowercase();
    let found: Vec<&Value> = members
        .iter()
        .filter(|m| {
            m["displayName"]
                .as_str()
                .is_some_and(|d| d.to_lowercase() == n)
                || m["email"].as_str().is_some_and(|e| e.to_lowercase() == n)
        })
        .collect();
    match found.as_slice() {
        [m] => {
            return Ok((
                m["userId"].as_str().unwrap_or_default().into(),
                m["displayName"].as_str().unwrap_or(name).into(),
            ));
        }
        [_, _, ..] => {
            return Err(Error::Invalid(format!(
                "@[{name}] matches several members; use their email"
            )));
        }
        [] => {}
    }
    if n.contains('@') || uuid::Uuid::parse_str(&n).is_ok() {
        let u = graph.call(
            "GET",
            &format!("users/{}?$select=id,displayName", seg(name.trim())),
            None,
        )?;
        if let (Some(id), Some(dn)) = (u["id"].as_str(), u["displayName"].as_str()) {
            return Ok((id.into(), dn.into()));
        }
    }
    Err(Error::Invalid(format!(
        "@[{name}] isn't a member of this chat; mention by email (find_people)"
    )))
}

/// The Graph message for the content arguments: body, cards, mentions, images and files.
fn compose(
    graph: &Graph,
    place: &Place,
    args: &Value,
    cx: Context,
    allow_files: bool,
) -> Result<Value> {
    let images = images_of(args, cx)?;
    let files = match args.get("files") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) if !allow_files && !list.is_empty() => {
            return Err(Error::Invalid(
                "files can't be added when editing; send a new message".into(),
            ));
        }
        Some(Value::Array(list)) if list.len() <= MAX_FILES => list
            .iter()
            .map(|f| bytes_of(f, cx, MAX_FILE))
            .collect::<Result<Vec<_>>>()?,
        Some(_) => {
            return Err(Error::Invalid(format!(
                "`files` is a list of up to {MAX_FILES}"
            )));
        }
    };
    if files.iter().map(|(_, b)| b.len()).sum::<usize>() > MAX_FILES_TOTAL {
        return Err(Error::Invalid(
            "the files of one message add up to 100 MB at most".into(),
        ));
    }
    let cards: Vec<Value> = match args.get("card") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list.clone(),
        Some(c) => vec![c.clone()],
    };
    for c in &cards {
        if c["type"] != "AdaptiveCard" {
            return Err(Error::Invalid(
                "a card is an Adaptive Card object: {\"type\": \"AdaptiveCard\", \"version\": \"1.5\", \"body\": […]}".into(),
            ));
        }
    }
    let markdown = text(args, "markdown");
    let html = text(args, "html");
    if markdown.is_some() && html.is_some() {
        return Err(Error::Invalid("give `markdown` or `html`, not both".into()));
    }
    if markdown.is_none()
        && html.is_none()
        && cards.is_empty()
        && images.is_empty()
        && files.is_empty()
    {
        return Err(Error::Invalid(
            "the message is empty: give markdown, html, card, images or files".into(),
        ));
    }
    // Only mentions and file sharing need the members (and Chat.Read): sending works without.
    let marker = regex::Regex::new(r"@\[([^\]\n]{1,100})\]").expect("fixed regex");
    let members = if markdown.is_some_and(|md| marker.is_match(md)) || !files.is_empty() {
        members(graph, place)?
    } else {
        Vec::new()
    };
    let mut mentioned: Vec<(String, String)> = Vec::new();
    let mut body = String::new();
    let mut attachments: Vec<Value> = Vec::new();
    if let Some(md) = markdown {
        let mut failure = None;
        let text = md.replace(['\u{e000}', '\u{e001}'], "");
        let text = marker.replace_all(&text, |c: &regex::Captures| {
            match mention_target(graph, &members, &c[1]) {
                Ok((user, shown)) => {
                    let at = mentioned
                        .iter()
                        .position(|(u, _)| *u == user)
                        .unwrap_or_else(|| {
                            mentioned.push((user, shown));
                            mentioned.len() - 1
                        });
                    format!("\u{e000}{at}\u{e001}")
                }
                Err(e) => {
                    failure.get_or_insert(e);
                    String::new()
                }
            }
        });
        if let Some(e) = failure {
            return Err(e);
        }
        let style = match args.get("style") {
            Some(Value::Bool(false)) => None,
            Some(Value::Bool(true)) | None => Some(Style::merged(graph.style()?.as_ref(), None)),
            Some(changes) => Some(Style::merged(graph.style()?.as_ref(), Some(changes))),
        }
        .transpose()
        .map_err(Error::Invalid)?
        .filter(|s| s.enabled);
        // Graph mentions and images live in the HTML body, so those messages stay plain.
        match style {
            Some(style) if mentioned.is_empty() && images.is_empty() => {
                let (tag, a) = card::attachment(&card::card(&text, &style));
                body.push_str(&tag);
                attachments.push(a);
            }
            _ => {
                let mut content = teams::html(&text);
                for (at, (_, shown)) in mentioned.iter().enumerate() {
                    content = content.replace(
                        &format!("\u{e000}{at}\u{e001}"),
                        &format!("<at id=\"{at}\">{}</at>", teams::escape_text(shown)),
                    );
                }
                body.push_str(&content);
            }
        }
    }
    if let Some(h) = html {
        body.push_str(h);
    }
    for (at, image) in images.iter().enumerate() {
        body.push_str(&format!(
            "<p><img src=\"../hostedContents/{}/$value\" alt=\"{}\" width=\"{}\" height=\"{}\"></p>",
            at + 1,
            teams::escape_text(&image.alt),
            image.width,
            image.height
        ));
    }
    for c in &cards {
        let (tag, a) = card::attachment(c);
        body.push_str(&tag);
        attachments.push(a);
    }
    let size = body.len()
        + attachments
            .iter()
            .map(|a| a["content"].as_str().map_or(0, str::len))
            .sum::<usize>();
    if size > card::LIMIT {
        return Err(Error::Invalid(format!(
            "the message is too long for Teams ({size} of {} characters); split it or attach it as a file",
            card::LIMIT
        )));
    }
    // Files go up last: a message refused above leaves nothing behind.
    for (name, bytes) in files {
        let a = upload(graph, place, &name, bytes, &members)?;
        body.push_str(&format!(
            "<attachment id=\"{}\"></attachment>",
            a["id"].as_str().unwrap_or_default()
        ));
        attachments.push(a);
    }
    let mut msg = Map::new();
    msg.insert(
        "body".into(),
        json!({"contentType": "html", "content": body}),
    );
    if !attachments.is_empty() {
        msg.insert("attachments".into(), json!(attachments));
    }
    if !mentioned.is_empty() {
        msg.insert(
            "mentions".into(),
            mentioned
                .iter()
                .enumerate()
                .map(|(at, (user, shown))| json!({"id": at, "mentionText": shown,
                    "mentioned": {"user": {"id": user, "displayName": shown, "userIdentityType": "aadUser"}}}))
                .collect(),
        );
    }
    if !images.is_empty() {
        msg.insert(
            "hostedContents".into(),
            images
                .iter()
                .enumerate()
                .map(|(at, i)| {
                    json!({"@microsoft.graph.temporaryId": (at + 1).to_string(),
                    "contentBytes": B64.encode(&i.bytes), "contentType": i.kind.content_type()})
                })
                .collect(),
        );
    }
    if let Some(imp) = text(args, "importance") {
        if !matches!(imp, "normal" | "high" | "urgent") {
            return Err(Error::Invalid(
                "importance is normal, high or urgent".into(),
            ));
        }
        msg.insert("importance".into(), json!(imp));
    }
    Ok(Value::Object(msg))
}

/// The chat with these people: the 1:1 Teams already has, or a new group chat.
fn chat_with(graph: &Graph, to: &[String], topic: Option<&str>) -> Result<String> {
    let me = graph.session()?.user_id;
    let base = graph.base().to_string();
    let mut members = vec![graph::member(&me, &base)];
    members.extend(to.iter().map(|u| graph::member(u, &base)));
    let mut body =
        json!({"chatType": if to.len() == 1 { "oneOnOne" } else { "group" }, "members": members});
    if to.len() > 1
        && let Some(t) = topic
    {
        body["topic"] = json!(t);
    }
    let chat = graph.call("POST", "chats", Some(body))?;
    chat["id"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::Invalid("Teams didn't return the chat".into()))
}

fn sent(m: &Value, place: &Place) -> Value {
    let mut out =
        json!({"ok": true, "id": m["id"], "at": m["createdDateTime"], "url": m["webUrl"]});
    match place {
        Place::Chat(id) => out["chat"] = json!(id),
        Place::Channel { team, channel } => {
            out["team"] = json!(team);
            out["channel"] = json!(channel);
        }
    }
    out
}

fn send(graph: &Graph, args: &Value, cx: Context) -> Result<Value> {
    let to: Vec<String> = match args.get("to") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(l)) => l
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => vec![s.trim().to_string()],
        Some(_) => return Err(Error::Invalid("`to` is a list of emails or ids".into())),
    };
    let place = if to.is_empty() {
        Place::from(args)?
    } else {
        if args.get("chat").is_some() || args.get("team").is_some() {
            return Err(Error::Invalid(
                "give `to` or a chat/channel, not both".into(),
            ));
        }
        Place::Chat(chat_with(graph, &to, text(args, "topic"))?)
    };
    let mut msg = compose(graph, &place, args, cx, true)?;
    let path = match (&place, text(args, "reply_to"), args.get("quote")) {
        (Place::Channel { .. }, Some(root), _) => {
            format!("{}/{}/replies", place.messages(), seg(root))
        }
        (Place::Channel { .. }, None, _) => {
            if let Some(s) = text(args, "subject") {
                msg["subject"] = json!(s);
            }
            place.messages()
        }
        (Place::Chat(_), Some(_), _) => {
            return Err(Error::Invalid(
                "`reply_to` is for channels; in a chat use `quote`".into(),
            ));
        }
        (Place::Chat(_), None, Some(Value::Array(ids))) if !ids.is_empty() => {
            let m = graph.call(
                "POST",
                &format!("{}/replyWithQuote", place.messages()),
                Some(json!({"messageIds": ids, "replyMessage": msg})),
            )?;
            return Ok(sent(&m, &place));
        }
        (Place::Chat(_), None, _) => place.messages(),
    };
    let m = graph.call("POST", &path, Some(msg))?;
    Ok(sent(&m, &place))
}

fn edit(graph: &Graph, args: &Value, cx: Context) -> Result<Value> {
    let place = Place::from(args)?;
    let path = place.message(need(args, "message")?, text(args, "reply"))?;
    let msg = compose(graph, &place, args, cx, false)?;
    graph.call("PATCH", &path, Some(msg))?;
    Ok(json!({"ok": true}))
}

fn delete(graph: &Graph, args: &Value) -> Result<Value> {
    let place = Place::from(args)?;
    let path = place.message(need(args, "message")?, text(args, "reply"))?;
    let action = if flag(args, "undo") {
        "undoSoftDelete"
    } else {
        "softDelete"
    };
    graph.call("POST", &format!("{path}/{action}"), None)?;
    Ok(json!({"ok": true}))
}

fn react(graph: &Graph, args: &Value) -> Result<Value> {
    let place = Place::from(args)?;
    let path = place.message(need(args, "message")?, text(args, "reply"))?;
    let emoji = need(args, "emoji")?;
    if emoji.chars().count() > 16 {
        return Err(Error::Invalid("`emoji` is one emoji".into()));
    }
    let action = if flag(args, "remove") {
        "unsetReaction"
    } else {
        "setReaction"
    };
    graph.call(
        "POST",
        &format!("{path}/{action}"),
        Some(json!({"reactionType": emoji})),
    )?;
    Ok(json!({"ok": true}))
}

fn style(graph: &Graph, args: &Value) -> Result<Value> {
    if flag(args, "reset") {
        graph.set_style(None)?;
    } else if let Some(changes) = args.get("changes") {
        let merged =
            Style::merged(graph.style()?.as_ref(), Some(changes)).map_err(Error::Invalid)?;
        graph.set_style(Some(serde_json::to_value(&merged)?))?;
    }
    let current = Style::merged(graph.style()?.as_ref(), None).map_err(Error::Invalid)?;
    Ok(serde_json::to_value(current)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_stay_one_path_segment() {
        assert_eq!(seg("19:abc_def@thread.v2"), "19:abc_def@thread.v2");
        assert_eq!(seg("a/../b?x=1#y"), "a%2F..%2Fb%3Fx%3D1%23y");
        assert_eq!(
            seg_path("Microsoft Teams Chat Files/a b.pdf"),
            "Microsoft%20Teams%20Chat%20Files/a%20b.pdf"
        );
    }

    #[test]
    fn places() {
        let chat = Place::from(&json!({"chat": "self"})).unwrap();
        assert_eq!(chat, Place::Chat("48:notes".into()));
        assert_eq!(chat.messages(), "chats/48:notes/messages");
        assert!(chat.message("1", Some("2")).is_err());
        let ch = Place::from(&json!({"team": "t", "channel": "19:c@thread.tacv2"})).unwrap();
        assert_eq!(
            ch.message("1", Some("2")).unwrap(),
            "teams/t/channels/19:c@thread.tacv2/messages/1/replies/2"
        );
        assert!(Place::from(&json!({"chat": "c", "team": "t"})).is_err());
        assert!(Place::from(&json!({"team": "t"})).is_err());
        assert!(Place::from(&json!({})).is_err());
    }

    #[test]
    fn file_names_are_safe() {
        assert_eq!(file_name("../a:b?.pdf"), "_a_b_.pdf");
        assert_eq!(file_name("  "), "file");
        assert_eq!(file_name("informe final.xlsx"), "informe final.xlsx");
    }

    #[test]
    fn paths_only_locally() {
        let remote = Context {
            local: false,
            can_write: true,
        };
        let local = Context {
            local: true,
            can_write: true,
        };
        assert!(bytes_of(&json!({"path": "/etc/hostname"}), remote, MAX_FILE).is_err());
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.txt");
        std::fs::write(&p, b"hola").unwrap();
        let (name, bytes) = bytes_of(&json!({"path": p}), local, MAX_FILE).unwrap();
        assert_eq!((name.as_str(), bytes.as_slice()), ("a.txt", &b"hola"[..]));
        let (name, bytes) = bytes_of(
            &json!({"data": "aG9sYQ==", "name": "x.txt"}),
            remote,
            MAX_FILE,
        )
        .unwrap();
        assert_eq!((name.as_str(), bytes.as_slice()), ("x.txt", &b"hola"[..]));
        assert!(bytes_of(&json!({"data": "!!"}), remote, MAX_FILE).is_err());
        assert!(bytes_of(&json!({"data": "aGk=", "path": "x"}), local, MAX_FILE).is_err());
        assert!(bytes_of(&json!({"data": "aGVsbG8="}), remote, 2).is_err());
    }

    #[test]
    fn messages_read_as_text_with_their_parts() {
        let m = json!({
            "id": "1", "createdDateTime": "2026-12-01T10:00:00Z", "messageType": "message",
            "from": {"user": {"id": "u1", "displayName": null}},
            "body": {"contentType": "html", "content":
                "<p>Mira <at id=\"0\">Ana</at></p><img src=\"https://graph.microsoft.com/v1.0/chats/c/messages/1/hostedContents/aWQ9eA==/$value\"><attachment id=\"f1\"></attachment>"},
            "importance": "high",
            "mentions": [{"mentionText": "Ana"}],
            "reactions": [{"reactionType": "like", "displayName": "👍", "user": {"user": {"id": "u2"}}}],
            "attachments": [
                {"id": "f1", "contentType": "reference", "name": "a.pdf", "contentUrl": "https://x/a.pdf"},
                {"id": "q1", "contentType": "messageReference", "content":
                    "{\"messagePreview\":\"hola\",\"messageSender\":{\"user\":{\"displayName\":\"Bea\"}}}"}
            ]
        });
        let names = [
            ("u1".to_string(), "Elvis".to_string()),
            ("u2".into(), "Ana".into()),
        ]
        .into_iter()
        .collect();
        let s = summarize(&m, &names);
        assert_eq!(s["from"], "Elvis");
        assert_eq!(s["text"], "Mira Ana");
        assert_eq!(s["importance"], "high");
        assert_eq!(s["mentions"], json!(["Ana"]));
        assert_eq!(s["reactions"], json!([{"emoji": "👍", "by": "Ana"}]));
        assert_eq!(
            s["attachments"][0],
            json!({"id": "f1", "kind": "file", "name": "a.pdf", "url": "https://x/a.pdf"})
        );
        assert_eq!(
            s["attachments"][1],
            json!({"id": "q1", "kind": "quote", "from": "Bea", "text": "hola"})
        );
        assert_eq!(
            s["attachments"][2],
            json!({"id": "aWQ9eA==", "kind": "image"})
        );
        let gone = summarize(
            &json!({"id": "2", "messageType": "message", "deletedDateTime": "x", "from": null}),
            &names,
        );
        assert_eq!(gone["deleted"], true);
        assert!(gone.get("text").is_none());
    }

    #[test]
    fn write_tools_need_a_write_token() {
        assert_eq!(definitions(false, "").len(), 8);
        assert_eq!(definitions(true, "").len(), 12);
        // Kuroko's permissions: reading and sending in chats, no teams, people or editing.
        let kuroko = "User.Read Chat.Read ChatMessage.Send profile openid email";
        let names: Vec<String> = definitions(true, kuroko)
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "whoami",
                "list_chats",
                "read_messages",
                "download_attachment",
                "send_message",
                "react",
                "message_style"
            ]
        );
        assert!(allowed(
            "edit_message",
            "https://graph.microsoft.com/Chat.ReadWrite"
        ));
        assert!(!allowed("find_people", kuroko));
        // Search wants both: the channel permission and a chat read.
        assert!(allowed(
            "search_messages",
            "Chat.ReadWrite ChannelMessage.Read.All"
        ));
        assert!(!allowed(
            "search_messages",
            "User.Read ChannelMessage.Read.All"
        ));
        assert!(!allowed("search_messages", kuroko));
        assert_eq!(
            missing("search_messages", kuroko),
            Some(&["ChannelMessage.Read.All"][..])
        );
        for t in definitions(true, "") {
            assert!(t["inputSchema"]["type"] == "object", "{}", t["name"]);
        }
    }
}
