//! Documentation comments: `///` above a declaration or field, `//!` for a module.
//!
//! Both are ordinary line comments to the lexer and the formatter. Only the
//! collection here gives them meaning, so a plain `//` note never becomes
//! documentation.

/// Lines of one documentation block that are read; later lines are ignored.
const MAX_LINES: usize = 256;
/// Characters of one documentation line that are kept.
const MAX_LINE_CHARACTERS: usize = 512;

/// The `///` block directly above the line that holds `offset`, as Markdown.
///
/// Attribute lines between the block and the declaration are skipped. A blank
/// line, a plain `//` comment or any other text ends the block.
pub fn before(text: &str, offset: usize) -> String {
    let Some(before) = text.get(..offset) else {
        return String::new();
    };
    let Some(line) = before.rfind('\n') else {
        return String::new();
    };
    let mut lines = Vec::new();
    for line in before[..line].split('\n').rev() {
        let line = line.trim();
        // An attribute on its own line; `#[key("x")] name: T;` is a field.
        if lines.is_empty() && line.starts_with("#[") && line.ends_with(']') {
            continue;
        }
        let Some(comment) = marked(line, "///") else {
            break;
        };
        if lines.len() < MAX_LINES {
            lines.push(comment);
        }
    }
    lines.reverse();
    join(&lines)
}

/// The `//!` block that opens a file, as Markdown.
pub fn module(text: &str) -> String {
    let lines = text
        .lines()
        .map(str::trim)
        .skip_while(|line| line.is_empty())
        .map_while(|line| marked(line, "//!"))
        .take(MAX_LINES)
        .collect::<Vec<_>>();
    join(&lines)
}

/// The first paragraph of a documentation block on one line.
pub fn summary(documentation: &str) -> String {
    documentation
        .lines()
        .map(str::trim)
        .skip_while(|line| line.is_empty())
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The text after `marker`, without the one space that conventionally follows it.
/// `////` is a plain comment, as in other languages with `///` documentation.
fn marked(line: &str, marker: &str) -> Option<String> {
    let comment = line.strip_prefix(marker)?;
    if marker == "///" && comment.starts_with('/') {
        return None;
    }
    Some(
        comment
            .strip_prefix(' ')
            .unwrap_or(comment)
            .trim_end()
            .chars()
            .take(MAX_LINE_CHARACTERS)
            .collect(),
    )
}

fn join(lines: &[String]) -> String {
    lines.join("\n").trim_matches('\n').to_owned()
}

#[cfg(test)]
mod tests {
    use super::{before, module, summary};

    #[test]
    fn only_triple_slash_lines_directly_above_document_a_declaration() {
        let text = "//! Module text.\n\n// maintenance note\n/// First line\n/// continues.\n///\n/// # Examples\n///\n/// ```srx\n///     indented\n/// ```\n#[key(\"x\")]\nvalue Port(int);\n";
        let offset = text.find("value").unwrap();
        assert_eq!(
            before(text, offset),
            "First line\ncontinues.\n\n# Examples\n\n```srx\n    indented\n```"
        );
        assert_eq!(
            summary(&before(text, offset)),
            "First line continues."
        );
        assert_eq!(module(text), "Module text.");
    }

    #[test]
    fn plain_comments_blank_lines_and_four_slashes_are_not_documentation() {
        for text in [
            "// note\nvalue Port(int);\n",
            "/// detached\n\nvalue Port(int);\n",
            "//// banner\nvalue Port(int);\n",
            "//! module only\nvalue Port(int);\n",
            "value Port(int);\n",
        ] {
            assert_eq!(
                before(text, text.find("value").unwrap()),
                "",
                "{text}"
            );
        }
        assert_eq!(module("/// item\nvalue Port(int);\n"), "");
    }
}
