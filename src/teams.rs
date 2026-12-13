//! Teams message bodies: the Markdown agents write, as the chat HTML Teams renders, and
//! the chat HTML Teams stores, as plain text.
/// The text of Teams chat HTML, mention names included, with a line per block.
pub fn plain_text(html: &str) -> String {
    let blocks =
        regex::Regex::new(r"(?i)<br\s*/?>|</(p|div|li|h[1-6]|tr|blockquote|pre)>").unwrap();
    let fragment = scraper::Html::parse_fragment(&blocks.replace_all(html, "$0\n"));
    let text: String = fragment
        .tree
        .nodes()
        .filter_map(|node| {
            let text = node.value().as_text()?;
            let hidden = node
                .ancestors()
                .filter_map(|a| a.value().as_element())
                .any(|e| matches!(e.name(), "script" | "style"));
            (!hidden).then(|| text.text.to_string())
        })
        .collect();
    text.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}
/// Text colors the answer may use, by name: mid tones that stay readable on Teams' light and
/// dark themes. Any other name is not a color and stays text.
const COLORS: [(&str, &str); 5] = [
    ("red", "#E74856"),
    ("orange", "#CA5010"),
    ("green", "#13A10E"),
    ("blue", "#2F80ED"),
    ("gray", "#8A8A8A"),
];
/// Render the assistant's Markdown as Teams chat HTML.
///
/// Blocks: paragraphs and line breaks, `#` headings (as `<h2>`/`<h3>`: an `<h1>` is too large
/// for a chat), `-`/`1.` lists nested by indentation with `[ ]`/`[x]` checklists, fenced code
/// blocks, `>` quotes (one level), `---` rules and pipe tables. Inline: `**bold**`, `*italic*`,
/// `~~strike~~`, `` `code` ``, `{green:text}` in one of the [`COLORS`], `\` escapes and
/// `[title](https://…)` links. Everything else is escaped text; only HTTPS links become anchors,
/// and the pipeline has already verified every URL in the answer against the registry.
pub fn html(markdown: &str) -> String {
    blocks(markdown, true)
}
fn blocks(markdown: &str, quotes: bool) -> String {
    let item = regex::Regex::new(r"^(\s*)([-*+]|\d{1,3}[.)])\s+(.*)$").unwrap();
    let lines: Vec<&str> = markdown.lines().collect();
    let mut out = String::new();
    let mut paragraph: Vec<String> = Vec::new();
    // (indent, tag) per open list; every open list has one open <li>.
    let mut lists: Vec<(usize, &str)> = Vec::new();
    let mut code: Option<(usize, String, Vec<String>)> = None;
    let mut blank = false;
    fn flush(out: &mut String, paragraph: &mut Vec<String>) {
        if !paragraph.is_empty() {
            out.push_str(&format!("<p>{}</p>", paragraph.join("<br>")));
            paragraph.clear();
        }
    }
    fn close(out: &mut String, lists: &mut Vec<(usize, &str)>, keep: usize) {
        while lists.len() > keep {
            let (_, tag) = lists.pop().unwrap();
            out.push_str(&format!("</li></{tag}>"));
        }
    }
    // A block ends the paragraph; indented, it belongs to the current list item, otherwise it
    // ends the list.
    fn open(
        out: &mut String,
        paragraph: &mut Vec<String>,
        lists: &mut Vec<(usize, &str)>,
        indent: usize,
    ) {
        flush(out, paragraph);
        if indent == 0 {
            close(out, lists, 0);
        }
    }
    let mut next = 0;
    while let Some(line) = lines.get(next) {
        next += 1;
        let indent = line.chars().take_while(|c| c.is_whitespace()).count();
        let trimmed = line.trim_start();
        if let Some((fence, lang, body)) = code.as_mut() {
            if trimmed.starts_with("```") {
                out.push_str(&codeblock(lang, body));
                code = None;
            } else {
                let strip = indent.min(*fence);
                body.push(line.chars().skip(strip).collect());
            }
            continue;
        }
        if let Some(lang) = trimmed.strip_prefix("```") {
            open(&mut out, &mut paragraph, &mut lists, indent);
            code = Some((indent, lang.trim().to_lowercase(), Vec::new()));
            blank = false;
            continue;
        }
        if trimmed.is_empty() {
            flush(&mut out, &mut paragraph);
            blank = true;
            continue;
        }
        if indent == 0 && rule(trimmed) {
            open(&mut out, &mut paragraph, &mut lists, 0);
            out.push_str("<hr>");
            blank = false;
            continue;
        }
        if indent == 0
            && let Some((level, text)) = heading(trimmed)
        {
            open(&mut out, &mut paragraph, &mut lists, 0);
            out.push_str(&format!("<h{level}>{}</h{level}>", inline(text)));
            blank = false;
            continue;
        }
        if quotes && let Some(first) = trimmed.strip_prefix('>') {
            open(&mut out, &mut paragraph, &mut lists, indent);
            let mut quoted = vec![first];
            while let Some(more) = lines
                .get(next)
                .and_then(|l| l.trim_start().strip_prefix('>'))
            {
                quoted.push(more);
                next += 1;
            }
            let body: Vec<&str> = quoted
                .iter()
                .map(|l| l.strip_prefix(' ').unwrap_or(l))
                .collect();
            out.push_str(&format!(
                "<blockquote>{}</blockquote>",
                blocks(&body.join("\n"), false)
            ));
            blank = false;
            continue;
        }
        // A row with pipes followed by a delimiter row with as many cells starts a table.
        let header = trimmed
            .contains('|')
            .then(|| cells(trimmed))
            .filter(|header| lines.get(next).and_then(|l| delimiter(l)) == Some(header.len()));
        if let Some(header) = header {
            open(&mut out, &mut paragraph, &mut lists, indent);
            next += 1;
            let mut rows = Vec::new();
            while let Some(row) = lines.get(next).filter(|l| {
                l.contains('|') && !l.trim().is_empty() && !l.trim_start().starts_with("```")
            }) {
                rows.push(cells(row));
                next += 1;
            }
            out.push_str(&table(&header, &rows));
            blank = false;
            continue;
        }
        if let Some(c) = item.captures(line) {
            flush(&mut out, &mut paragraph);
            let indent = c[1].chars().count();
            let tag = if c[2].starts_with(|c: char| c.is_ascii_digit()) {
                "ol"
            } else {
                "ul"
            };
            while lists.last().is_some_and(|(i, _)| *i > indent) {
                let keep = lists.len() - 1;
                close(&mut out, &mut lists, keep);
            }
            match lists.last() {
                Some((i, t)) if *i == indent && *t == tag => out.push_str("</li>"),
                Some((i, _)) if *i == indent => {
                    let keep = lists.len() - 1;
                    close(&mut out, &mut lists, keep);
                    out.push_str(&format!("<{tag}>"));
                    lists.push((indent, tag));
                }
                _ => {
                    out.push_str(&format!("<{tag}>"));
                    lists.push((indent, tag));
                }
            }
            // Teams has no checkboxes in messages: checklist items start with a ballot box.
            let (mark, text) = match c[3].split_at_checked(4) {
                Some(("[ ] ", text)) => ("☐ ", text),
                Some(("[x] " | "[X] ", text)) => ("☑ ", text),
                _ => ("", &c[3]),
            };
            out.push_str(&format!("<li>{mark}{}", inline(text)));
            blank = false;
            continue;
        }
        if !lists.is_empty() && !(blank && indent == 0) {
            // Continuation of the open list item.
            out.push_str(&format!("<br>{}", inline(trimmed)));
            blank = false;
            continue;
        }
        close(&mut out, &mut lists, 0);
        paragraph.push(inline(trimmed));
        blank = false;
    }
    if let Some((_, lang, body)) = &code {
        out.push_str(&codeblock(lang, body));
    }
    flush(&mut out, &mut paragraph);
    close(&mut out, &mut lists, 0);
    out
}
/// `---`, `***` or `___`, three or more and spaces allowed: a horizontal rule.
pub(super) fn rule(line: &str) -> bool {
    let marks: Vec<char> = line.chars().filter(|c| !c.is_whitespace()).collect();
    marks.len() >= 3 && matches!(marks[0], '-' | '*' | '_') && marks.iter().all(|m| *m == marks[0])
}
/// `#` to `######` and a space: the heading level (`#`/`##` as 2, deeper as 3) and its text.
pub(super) fn heading(line: &str) -> Option<(u8, &str)> {
    let text = line.trim_start_matches('#');
    let level = line.len() - text.len();
    ((1..=6).contains(&level) && text.starts_with(' ') && !text.trim().is_empty())
        .then(|| (if level <= 2 { 2 } else { 3 }, text.trim()))
}
/// The cells of a pipe-table row. `|` separates cells unless escaped (`\|`) or inside a code
/// span; the outer pipes are optional.
pub(super) fn cells(row: &str) -> Vec<String> {
    let row = row.trim();
    let row = row.strip_prefix('|').unwrap_or(row);
    let mut cells = vec![String::new()];
    let mut code = false;
    let mut chars = row.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'|') => {
                chars.next();
                cells.last_mut().unwrap().push('|');
            }
            '|' if !code => cells.push(String::new()),
            _ => {
                code ^= c == '`';
                cells.last_mut().unwrap().push(c);
            }
        }
    }
    if row.ends_with('|') && cells.last().is_some_and(String::is_empty) {
        cells.pop();
    }
    cells.iter().map(|c| c.trim().to_owned()).collect()
}
/// The number of columns of a table delimiter row such as `| --- | :---: |`.
pub(super) fn delimiter(line: &str) -> Option<usize> {
    let cells = cells(line);
    let dashes = |cell: &String| {
        let cell = cell.strip_prefix(':').unwrap_or(cell);
        let cell = cell.strip_suffix(':').unwrap_or(cell);
        !cell.is_empty() && cell.chars().all(|c| c == '-')
    };
    (line.contains('|') && cells.iter().all(dashes)).then_some(cells.len())
}
/// A table with the header's columns: shorter rows are padded and extra cells dropped.
fn table(header: &[String], rows: &[Vec<String>]) -> String {
    let row = |tag: &str, cells: &[String]| {
        let cells: String = (0..header.len())
            .map(|k| {
                let cell = cells.get(k).map_or("", String::as_str);
                format!("<{tag}>{}</{tag}>", inline(cell))
            })
            .collect();
        format!("<tr>{cells}</tr>")
    };
    let body: String = rows.iter().map(|cells| row("td", cells)).collect();
    format!(
        "<table><thead>{}</thead><tbody>{body}</tbody></table>",
        row("th", header)
    )
}
/// Text made safe to place inside Teams HTML.
pub fn escape_text(text: &str) -> String {
    escape(text)
}
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
fn codeblock(lang: &str, lines: &[String]) -> String {
    // Languages Teams highlights in a <codeblock>; anything else is plain text.
    const LANGUAGES: [&str; 12] = [
        "bash",
        "csharp",
        "http",
        "java",
        "javascript",
        "json",
        "powershell",
        "python",
        "sql",
        "typescript",
        "xml",
        "yaml",
    ];
    let class = match lang {
        "sh" | "shell" | "curl" => "bash",
        "js" => "javascript",
        "ts" => "typescript",
        "yml" => "yaml",
        "cs" | "c#" => "csharp",
        "py" => "python",
        "ps1" => "powershell",
        l if LANGUAGES.contains(&l) => l,
        _ => "plaintext",
    };
    let body = lines
        .iter()
        .map(|l| {
            let text = l.trim_start_matches(' ');
            format!("{}{}", "&nbsp;".repeat(l.len() - text.len()), escape(text))
        })
        .collect::<Vec<_>>()
        .join("<br>");
    format!("<codeblock class=\"{class}\"><code>{body}</code></codeblock>")
}
fn inline(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    // The character before `rest`: an underscore inside a word is not emphasis.
    let mut before = None;
    while let Some(c) = rest.chars().next() {
        let (html, used) =
            span(rest, before).unwrap_or_else(|| (escape(&rest[..c.len_utf8()]), c.len_utf8()));
        out.push_str(&html);
        before = rest[..used].chars().next_back();
        rest = &rest[used..];
    }
    out
}
/// The inline element at the start of `text`: its HTML and the bytes it spans.
fn span(text: &str, before: Option<char>) -> Option<(String, usize)> {
    let mut chars = text.chars();
    match chars.next()? {
        '\\' => chars
            .next()
            .filter(char::is_ascii_punctuation)
            .map(|c| (escape(&c.to_string()), 2)),
        '`' => text[1..].find('`').map(|end| {
            (
                format!("<code>{}</code>", escape(&text[1..1 + end])),
                end + 2,
            )
        }),
        '*' | '_' | '~' => emphasis(text, before),
        '{' => color(text),
        '[' => link(text).map(|(label, url, used)| {
            let html = format!("<a href=\"{}\">{}</a>", escape(url), inline(label));
            (html, used)
        }),
        _ => None,
    }
}
/// `***bold italic***`, `**bold**`, `__bold__`, `~~strike~~`, `*italic*` and `_italic_`. The
/// text inside neither starts nor ends with a space, and underscores count only at word
/// boundaries, so `2 * 3` and `snake_case` names stay text.
fn emphasis(text: &str, before: Option<char>) -> Option<(String, usize)> {
    const MARKS: [(&str, &str, &str); 6] = [
        ("***", "<b><i>", "</i></b>"),
        ("**", "<b>", "</b>"),
        ("__", "<b>", "</b>"),
        ("~~", "<s>", "</s>"),
        ("*", "<i>", "</i>"),
        ("_", "<i>", "</i>"),
    ];
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    for (mark, open, close) in MARKS {
        let underscore = mark.starts_with('_');
        let Some(inner) = text.strip_prefix(mark) else {
            continue;
        };
        if inner.starts_with(char::is_whitespace) || (underscore && word(before)) {
            continue;
        }
        let mut from = 0;
        while let Some(at) = inner[from..].find(mark).map(|at| at + from) {
            // A single mark does not close inside a longer run: `*a **b** c*` is one italic.
            let run = inner[at..]
                .bytes()
                .take_while(|b| *b == mark.as_bytes()[0])
                .count();
            let closes = at > 0
                && !inner[..at].ends_with(char::is_whitespace)
                && !(underscore && word(inner[at + mark.len()..].chars().next()))
                && (mark.len() > 1 || run == 1);
            if closes {
                let html = format!("{open}{}{close}", inline(&inner[..at]));
                return Some((html, at + 2 * mark.len()));
            }
            from = at + if mark.len() == 1 { run } else { 1 };
        }
    }
    None
}
/// `{green:text}`: the text in one of the [`COLORS`]. Another name, a nested brace or an
/// empty text stays as written.
fn color(text: &str) -> Option<(String, usize)> {
    colored(text).map(|(hex, body, used)| {
        let html = format!("<span style=\"color:{hex}\">{}</span>", inline(body));
        (html, used)
    })
}
/// `{green:text}` at the start of `text`: the color's hex value, the text and the bytes it spans.
pub(super) fn colored(text: &str) -> Option<(&'static str, &str, usize)> {
    let colon = 1 + text[1..].char_indices().take(8).find(|(_, c)| *c == ':')?.0;
    let (_, hex) = COLORS.iter().find(|(name, _)| *name == &text[1..colon])?;
    let body = &text[colon + 1..];
    let end = body.find(['{', '}'])?;
    (body[end..].starts_with('}') && !body[..end].trim().is_empty())
        .then(|| (*hex, body[..end].trim(), colon + end + 2))
}
/// `[label](https://url)` at the start of `text`, with balanced parentheses in the URL.
pub(super) fn link(text: &str) -> Option<(&str, &str, usize)> {
    let close = text.find("](")?;
    let label = &text[1..close];
    if label.trim().is_empty() || label.contains(['[', ']']) {
        return None;
    }
    let start = close + 2;
    let mut depth = 0usize;
    for (i, c) in text[start..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' => {
                let url = &text[start..start + i];
                return (url.starts_with("https://") && url::Url::parse(url).is_ok()).then_some((
                    label,
                    url,
                    start + i + 1,
                ));
            }
            c if c.is_whitespace() || c == '"' || c == '<' => return None,
            _ => {}
        }
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn html_is_data() {
        assert_eq!(
            plain_text(
                "<p><at id='0'>Ana</at> Hola &amp; adiós</p><script>evil()</script><p>a<br>b</p>"
            ),
            "Ana Hola & adiós\na\nb"
        );
    }
    #[test]
    fn markdown_answer_renders_as_escaped_teams_html() {
        let answer = "El servicio **Crear ODC** se invoca con `POST /api/v1/solicitudes/crear`.\nSegunda línea <script>x</script> & más.\n\nPasos:\n1. Arma el cuerpo:\n   ```json\n   {\n     \"Servicios\": []\n   }\n   ```\n2. Envía la solicitud.\n\n- Campo `RutTramitador`\n  - Subcampo\n- [evil](javascript:alert(1)) [ok](https://dev.azure.com/o/p/_wiki?pagePath=%2FA%20(b))\n\n**Fuentes**\n- [Crear ODC (Solicitud de Servicio)](https://dev.azure.com/o/p/_wiki/wikis/w?pagePath=%2FCrear%20ODC&x=1): wiki del proyecto P.";
        let html = html(answer);
        assert_eq!(
            html,
            concat!(
                "<p>El servicio <b>Crear ODC</b> se invoca con <code>POST /api/v1/solicitudes/crear</code>.",
                "<br>Segunda línea &lt;script&gt;x&lt;/script&gt; &amp; más.</p>",
                "<p>Pasos:</p>",
                "<ol><li>Arma el cuerpo:<codeblock class=\"json\"><code>{<br>&nbsp;&nbsp;&quot;Servicios&quot;: []<br>}</code></codeblock>",
                "</li><li>Envía la solicitud.</li></ol>",
                "<ul><li>Campo <code>RutTramitador</code><ul><li>Subcampo</li></ul>",
                "</li><li>[evil](javascript:alert(1)) <a href=\"https://dev.azure.com/o/p/_wiki?pagePath=%2FA%20(b)\">ok</a></li></ul>",
                "<p><b>Fuentes</b></p>",
                "<ul><li><a href=\"https://dev.azure.com/o/p/_wiki/wikis/w?pagePath=%2FCrear%20ODC&amp;x=1\">Crear ODC (Solicitud de Servicio)</a>: wiki del proyecto P.</li></ul>",
            )
        );
        assert_eq!(super::html("¡Hola!"), "<p>¡Hola!</p>");
        assert_eq!(super::html("a ** b ` c [d]"), "<p>a ** b ` c [d]</p>");
    }
    #[test]
    fn rich_markdown_renders_tables_quotes_rules_checklists_and_colors() {
        let answer = "## Estado de **Crear ODC**\n\nEl servicio está *disponible* y ~~en pruebas~~ en producción.\n| Ambiente | Estado | Nota |\n|---|:---:|---|\n| QA | {green:OK} | `GET /a\\|b` |\n| Prod | {red: Caído} |\n\n> **Importante:** revisar el *token*.\n> > anidado\n\n---\n- [x] Desplegado\n- [ ] Validado";
        assert_eq!(
            html(answer),
            concat!(
                "<h2>Estado de <b>Crear ODC</b></h2>",
                "<p>El servicio está <i>disponible</i> y <s>en pruebas</s> en producción.</p>",
                "<table><thead><tr><th>Ambiente</th><th>Estado</th><th>Nota</th></tr></thead><tbody>",
                "<tr><td>QA</td><td><span style=\"color:#13A10E\">OK</span></td><td><code>GET /a|b</code></td></tr>",
                "<tr><td>Prod</td><td><span style=\"color:#E74856\">Caído</span></td><td></td></tr>",
                "</tbody></table>",
                "<blockquote><p><b>Importante:</b> revisar el <i>token</i>.<br>&gt; anidado</p></blockquote>",
                "<hr><ul><li>☑ Desplegado</li><li>☐ Validado</li></ul>",
            )
        );
        assert_eq!(
            html(
                "1. Paso\n   | a | b |\n   | - | - |\n   | 1 | 2 |\n2. Otro\n# Grande\n#### Chico\n#hashtag"
            ),
            concat!(
                "<ol><li>Paso<table><thead><tr><th>a</th><th>b</th></tr></thead>",
                "<tbody><tr><td>1</td><td>2</td></tr></tbody></table></li><li>Otro</li></ol>",
                "<h2>Grande</h2><h3>Chico</h3><p>#hashtag</p>",
            )
        );
        // Without a delimiter row a pipe is text.
        assert_eq!(html("a | b\nc | d"), "<p>a | b<br>c | d</p>");
    }
    #[test]
    fn emphasis_needs_clear_boundaries_and_unknown_markup_stays_text() {
        assert_eq!(
            html("*a **b** c* y ***ambos*** y **a *b* c** y _nota_"),
            "<p><i>a <b>b</b> c</i> y <b><i>ambos</i></b> y <b>a <i>b</i> c</b> y <i>nota</i></p>"
        );
        assert_eq!(
            html(
                "snake_case_name, 2 * 3 * 4, \\*literal\\*, C:\\Users\\x, {purple:no}, {red:} {red:a{b}}"
            ),
            "<p>snake_case_name, 2 * 3 * 4, *literal*, C:\\Users\\x, {purple:no}, {red:} {red:a{b}}</p>"
        );
        assert_eq!(
            html("https://dev.azure.com/o/p/_git/r/_build?x=1_2"),
            "<p>https://dev.azure.com/o/p/_git/r/_build?x=1_2</p>"
        );
        assert_eq!(
            html("{green:<b>ok</b>}"),
            "<p><span style=\"color:#13A10E\">&lt;b&gt;ok&lt;/b&gt;</span></p>"
        );
    }
}
