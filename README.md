<p align="center"><img src="site/public/logo.png" alt="" width="96"></p>

<h1 align="center">BreviTeams</h1>

<p align="center"><b>Microsoft Teams, for your AI agents.</b><br>
Read and send Teams messages as yourself, from any agent, through a server of your own.</p>

<p align="center">
  <a href="https://breviteams.elvisbrevi.cl">Website</a> ·
  <a href="https://crates.io/crates/breviteams">crates.io</a> ·
  <a href="https://github.com/elvisbrevi/BreviTeams/releases">Downloads</a>
</p>

<p align="center">
  <a href="https://breviteams.elvisbrevi.cl"><img src="https://raw.githubusercontent.com/elvisbrevi/BreviTeams/main/docs/trailer.gif" alt="BreviTeams trailer" width="720"></a>
</p>

## Get started

On your server:

```bash
cargo install --locked --git https://github.com/elvisbrevi/BreviTeams
breviteams setup       # encrypted vault + your Entra app + Microsoft sign-in + (optional) fixed URL
breviteams server on   # starts the MCP server and gives you the command for your agents
```

On each machine where an agent runs, paste the command `server on` gave you. Nothing to install:

```bash
claude mcp add --scope user --transport http breviteams https://…/mcp --header "Authorization: Bearer bt_…"
```

Then ask your agent things like *"what did Ana write in our chat today?"* or *"send the
summary to the project group as a green card, with the PDF attached"*. It only reads or
sends when you ask; there is no bot answering on its own.

## What agents can do

| Tool | What it does |
|---|---|
| `whoami` | The Microsoft account and the permissions granted |
| `list_chats` | Your chats (1:1, group, meeting), most recent first, filtered by topic or member |
| `read_messages` | A chat's or channel's messages: sender, time, text, cards, mentions, reactions, quotes, images, files; channel threads with `message` |
| `search_messages` | Search across your messages (Microsoft Search syntax) |
| `list_teams` | Your teams and their channels |
| `find_people` | People in your organization, to start a chat or mention them |
| `download_attachment` | A file or image of a message (up to 10 MB) |
| `send_message` | Send to a chat, your notes (`self`), a channel (new post or reply) or people by email (opens or creates the chat) |
| `edit_message` / `delete_message` | Edit or delete (and undelete) your own messages |
| `react` | Add or remove any emoji reaction |
| `message_style` | See or change the default look of Markdown messages |

Read-only tokens get the first seven and can view the style, not change it.

### Messages

`send_message` takes any mix of:

- **`markdown`**: headings, bold, italics, strike, code and code blocks, lists, tables, quotes,
  links, `{red:colored text}` and mentions as `@[Name]` or `@[email]`. By default it's sent as a
  styled Adaptive Card: a colored stripe along the left edge and a band with a label and an emoji
  (`🤖 Generado con IA`). Change it once with `message_style`, per message with `style`, or turn
  it off with `"style": false`.
- **`html`**: raw Teams HTML.
- **`card`**: any Adaptive Card (or a list of them), version 1.5 or lower: ColumnSet, FactSet,
  Table, Image, container styles, background images, `Action.OpenUrl` buttons. Teams only runs
  other actions for bots, not for messages a person sends.
- **`images`**: up to 4 images shown inside the message (PNG, JPEG, GIF; 2.9 MB in total). A
  card can show them with `../hostedContents/1/$value`.
- **`files`**: up to 10 attachments of any type (25 MB each, 100 MB in total). In a chat they go
  to your OneDrive, in `Microsoft Teams Chat Files`, shared with the chat's members, as Teams
  does. In a channel they go to the channel's files.
- **`quote`** (chats): reply quoting earlier messages. **`reply_to`** and **`subject`** (channels).
  **`importance`**: `normal`, `high` or `urgent`.

Agents send files as base64 (`data`). `breviteams mcp` and `breviteams run`, on the server
itself, also accept a `path`.

## Your Entra app

BreviTeams has no shared app and no third party between you and Microsoft: each installation
signs in with **its own Entra app registration**, in your tenant, kept encrypted in the server's
vault. `breviteams setup` (or `breviteams login`) asks for it the first time:

1. In <https://entra.microsoft.com>: *Identity → Applications → App registrations → New
   registration*. Name: `BreviTeams`. Account types: *this organizational directory only*.
   Redirect URI: *Public client/native (mobile & desktop)* → `http://localhost`.
2. *API permissions → Add a permission → Microsoft Graph → Delegated permissions*:
   `User.Read User.ReadBasic.All Chat.ReadWrite ChannelMessage.Send Team.ReadBasic.All
   Channel.ReadBasic.All Files.ReadWrite.All offline_access`. To read and edit channels, also
   `ChannelMessage.Read.All ChannelMessage.ReadWrite` (searching messages needs the first one too),
   but only if an administrator will click
   *Grant admin consent*: until then, nobody can sign in with the app.
3. Copy the *Application (client) ID* and the *Directory (tenant) ID* from its Overview.

```bash
breviteams login --client-id <application-id> --tenant <tenant-id>   # or let it ask you
```

BreviTeams asks Microsoft for **the permissions your app registration has, nothing more**
(`.default`), so it never asks you to approve more than the app already has. They're delegated:
it sees and does only what you can in Teams, as you. Agents only see the tools those permissions
allow; when an administrator grants more, the next token renewal (within the hour) picks them up
and agents see the new tools when they reconnect:

| Feature | Needs (any of) |
|---|---|
| `list_chats` | `Chat.Read`, `Chat.ReadWrite` |
| `read_messages`, `download_attachment` | `Chat.Read`, `Chat.ReadWrite`, `ChannelMessage.Read.All` (channels) |
| `search_messages` | `ChannelMessage.Read.All` **and** `Chat.Read` or `Chat.ReadWrite` |
| `send_message`, `react` | `ChatMessage.Send`, `Chat.ReadWrite`, `ChannelMessage.Send` (channels) |
| `edit_message`, `delete_message` | `Chat.ReadWrite`, `ChannelMessage.ReadWrite` (channels) |
| `list_teams` | `Team.ReadBasic.All` |
| `find_people`, mentions by email | `User.ReadBasic.All` |
| Sending to people by email (`to`) | `Chat.ReadWrite` (or `Chat.Create`) |
| Attachments (`files`), downloading shared files | `Files.ReadWrite.All` |

The whole list of step 2 doesn't need an administrator unless your organization requires one for
every app; the two channel permissions always do. With only `User.Read Chat.Read
ChatMessage.Send` you can still read and send (Markdown, cards, images, mentions of chat
members, quotes) and react in your chats.

`breviteams status` shows the app and the account; `breviteams login --client-id … --tenant …`
(or `setup` with the same flags) switches to another app. Sign out with `breviteams logout`; Microsoft keeps the consent until you revoke it at <https://myapplications.microsoft.com>.

## Fixed URL

Without a domain, the URL changes every time you start the server (Cloudflare Quick Tunnel).
With a domain on Cloudflare it stays fixed, and claude.ai or ChatGPT can use it as a custom
connector (you sign in with the master password):

```bash
breviteams setup            # once: sign in to Cloudflare and pick the domain
breviteams server command   # the command, whenever you need it
```

For systemd, `breviteams serve` runs in the foreground with `BREVITEAMS_PASSWORD` in the
environment.

## From the terminal

The same tools, without an agent:

```bash
breviteams tools                                              # list them
breviteams run list_chats '{"query": "Ana"}'
breviteams run send_message '{"to": ["ana@contoso.com"], "markdown": "**Hola** Ana"}'
breviteams run send_message '{"chat": "self", "files": [{"path": "report.pdf", "name": "report.pdf"}]}'
```

Local agents (same machine) can use `breviteams mcp` over stdio.

## Security

- Your Entra app's ids, the Microsoft refresh token, the agent tokens (SHA-256 hashes only)
  and the Cloudflare tunnel token live in one vault file encrypted with **XChaCha20-Poly1305**, under a key derived from
  your master password with **Argon2id**. It's written atomically with `0600` permissions.
- Access tokens stay in memory and only go to `graph.microsoft.com`. Graph URLs from
  Microsoft's answers (paging links) are followed only on that host.
- Signing in with another account (or out) drops the cached access token at once.
- Agent tokens can be read-only or read-write (`breviteams token create --scope read`), and are
  revoked with `breviteams token revoke`. An invalid token waits 500 ms before the answer.
- The HTTP server rejects browser requests (an `Origin` header) unless you pass
  `--allow-browser-origins`.
- Remote agents can't read files on the server: they send attachments as data.

## Development

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

`tests/graph_mock.rs` exercises sending, reading, editing and reacting against a fake Graph.

The landing page is `site/` (a static Cloudflare Worker: `cd site && npx wrangler deploy`). Its
trailer is rebuilt with `docs/trailer/build.sh`: `chat.cjs` (Playwright) and `term.py` draw the
footage, `vidcapture` edits it from `trailer.json`, and the script copies the results to the site
and the README.

[MIT](LICENSE) license.
