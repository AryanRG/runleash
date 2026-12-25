//! Minimal non-evaluating shell command lexer and POSIX shell quoting helpers
//! (sections 3.8.3, 3.8.4, and 3.8.6).

/// One parsed simple command token sequence.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SimpleCommand {
    pub assignments: Vec<String>,
    pub words: Vec<String>,
}

/// Quotes `input` as a single POSIX single-quoted shell word, escaping any
/// embedded single quotes as `'\''` (section 3.8.3).
///
/// The result is always wrapped in single quotes so a POSIX shell recovers the
/// exact input string (for any string without NUL bytes).
#[must_use]
pub fn shell_quote_single(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Quotes `input` as a single POSIX single-quoted shell word only if it is
/// empty or contains any byte outside `A-Z a-z 0-9 _ @ % + = : , . / -`
/// (section 3.8.6 step 5).
#[must_use]
pub fn shell_quote_if_needed(input: &str) -> String {
    if !input.is_empty() && input.bytes().all(is_shell_safe_unquoted_byte) {
        input.to_owned()
    } else {
        shell_quote_single(input)
    }
}

#[must_use]
fn is_shell_safe_unquoted_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
        )
}

/// Returns true if `name` is a valid POSIX shell variable identifier
/// (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub fn is_valid_shell_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Returns true if `word` has the form `NAME=VALUE` with a valid shell identifier `NAME`.
#[must_use]
pub fn is_env_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => is_valid_shell_var_name(name),
        None => false,
    }
}

#[derive(Clone, Debug)]
struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RedirExpect {
    None,
    NormalTarget,
    Heredoc { strip_tabs: bool },
}

#[derive(Debug)]
struct LexedWord {
    text: String,
    quoted_before_eq: bool,
    any_quoted: bool,
    has_cmd_subst: bool,
}

/// Maximum nesting depth for mutually recursive double-quote / `$(...)` scanning.
const MAX_LEX_NESTING_DEPTH: usize = 64;

/// Splits a shell string into simple commands without evaluating expansions.
///
/// Returns `None` if the input contains unbalanced quotes, unclosed command
/// substitutions, excessive quote/substitution nesting, a trailing unquoted
/// backslash, or an unterminated/malformed heredoc. Command substitutions
/// (`$(...)`, `` `...` ``) and heredoc bodies are kept opaque and not
/// recursively analyzed (section 3.8.4).
#[must_use]
pub fn lex_simple_commands(input: &str) -> Option<Vec<SimpleCommand>> {
    let bytes = input.as_bytes();
    let mut pos: usize = 0;
    let mut commands = Vec::new();
    let mut current = SimpleCommand::default();
    let mut pending_heredocs: Vec<PendingHeredoc> = Vec::new();
    let mut expect_redir = RedirExpect::None;

    loop {
        skip_horizontal_ws_and_continuations(bytes, &mut pos);

        if pos >= bytes.len() {
            if matches!(expect_redir, RedirExpect::Heredoc { .. }) || !pending_heredocs.is_empty() {
                return None;
            }
            finish_command(&mut commands, &mut current);
            return Some(commands);
        }

        let b = bytes[pos];

        // Comment at token start runs to the end of the line (not consuming `\n`).
        if b == b'#' {
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }

        // Newline separates commands and begins any pending heredoc bodies.
        if b == b'\n' {
            if matches!(expect_redir, RedirExpect::Heredoc { .. }) {
                return None;
            }
            expect_redir = RedirExpect::None;
            pos += 1;
            finish_command(&mut commands, &mut current);
            if !pending_heredocs.is_empty() {
                consume_heredocs(input, &mut pos, &mut pending_heredocs)?;
            }
            continue;
        }

        // Process substitutions `<(...)` / `>(...)` are treated as opaque words,
        // not redirections or command separators.
        if (b == b'<' || b == b'>') && bytes.get(pos + 1) == Some(&b'(') {
            let start = pos;
            pos += 2;
            scan_balanced_parens(input, &mut pos, 0)?;
            let word = LexedWord {
                text: input[start..pos].to_owned(),
                quoted_before_eq: false,
                any_quoted: false,
                has_cmd_subst: true,
            };
            push_lexed_word(word, &mut current, &mut expect_redir, &mut pending_heredocs)?;
            continue;
        }

        // Command-list operators.
        if let Some(op_len) = match_list_operator(bytes, pos) {
            if matches!(expect_redir, RedirExpect::Heredoc { .. }) {
                return None;
            }
            expect_redir = RedirExpect::None;
            pos += op_len;
            finish_command(&mut commands, &mut current);
            continue;
        }

        // Redirection operators (including optional adjacent numeric fd prefix).
        if expect_redir == RedirExpect::None {
            if let Some((redir_len, next_expect)) = match_redirection_operator(bytes, pos) {
                pos += redir_len;
                expect_redir = next_expect;
                continue;
            }
        }

        let mut word = lex_word(input, &mut pos)?;
        // Bash array literals are a single assignment, even after `declare -a`.
        // A separate `(` still starts a subshell.
        if bytes.get(pos) == Some(&b'(')
            && !word.any_quoted
            && word
                .text
                .strip_suffix("+=")
                .or_else(|| word.text.strip_suffix('='))
                .is_some_and(is_valid_shell_var_name)
        {
            let start = pos;
            pos += 1;
            scan_balanced_parens(input, &mut pos, 0)?;
            word.text.push_str(&input[start..pos]);
            if current.words.is_empty() && expect_redir == RedirExpect::None {
                current.assignments.push(word.text);
                continue;
            }
        }
        push_lexed_word(word, &mut current, &mut expect_redir, &mut pending_heredocs)?;
    }
}

fn push_lexed_word(
    word: LexedWord,
    current: &mut SimpleCommand,
    expect_redir: &mut RedirExpect,
    pending_heredocs: &mut Vec<PendingHeredoc>,
) -> Option<()> {
    match *expect_redir {
        RedirExpect::NormalTarget => {
            *expect_redir = RedirExpect::None;
        }
        RedirExpect::Heredoc { strip_tabs } => {
            *expect_redir = RedirExpect::None;
            if word.has_cmd_subst || word.text.is_empty() {
                return None;
            }
            pending_heredocs.push(PendingHeredoc {
                delimiter: word.text,
                strip_tabs,
            });
        }
        RedirExpect::None => {
            if current.words.is_empty()
                && current.assignments.is_empty()
                && !word.any_quoted
                && is_command_introducer_keyword(&word.text)
            {
                return Some(());
            }

            if current.words.is_empty() && !word.quoted_before_eq && is_env_assignment(&word.text) {
                current.assignments.push(word.text);
            } else {
                current.words.push(word.text);
            }
        }
    }
    Some(())
}

fn is_command_introducer_keyword(word: &str) -> bool {
    matches!(
        word,
        "{" | "}"
            | "!"
            | "if"
            | "then"
            | "elif"
            | "else"
            | "fi"
            | "do"
            | "done"
            | "while"
            | "until"
            | "esac"
    )
}

fn finish_command(commands: &mut Vec<SimpleCommand>, current: &mut SimpleCommand) {
    if !current.words.is_empty() || !current.assignments.is_empty() {
        commands.push(core::mem::take(current));
    }
}

fn skip_horizontal_ws_and_continuations(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() {
        match bytes[*pos] {
            b' ' | b'\t' | b'\r' => *pos += 1,
            b'\\' => {
                if bytes.get(*pos + 1) == Some(&b'\n') {
                    *pos += 2;
                } else if bytes.get(*pos + 1) == Some(&b'\r') && bytes.get(*pos + 2) == Some(&b'\n')
                {
                    *pos += 3;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
}

fn consume_heredocs(input: &str, pos: &mut usize, pending: &mut Vec<PendingHeredoc>) -> Option<()> {
    let bytes = input.as_bytes();
    for hd in pending.drain(..) {
        let mut found = false;
        while *pos < bytes.len() {
            let line_start = *pos;
            let mut line_end = line_start;
            while line_end < bytes.len() && bytes[line_end] != b'\n' {
                line_end += 1;
            }
            *pos = if line_end < bytes.len() {
                line_end + 1
            } else {
                line_end
            };

            let mut line = &input[line_start..line_end];
            if let Some(stripped) = line.strip_suffix('\r') {
                line = stripped;
            }
            if hd.strip_tabs {
                line = line.trim_start_matches('\t');
            }
            if line == hd.delimiter {
                found = true;
                break;
            }
        }
        if !found {
            return None;
        }
    }
    Some(())
}

fn match_list_operator(bytes: &[u8], pos: usize) -> Option<usize> {
    let b0 = *bytes.get(pos)?;
    let b1 = bytes.get(pos + 1).copied();
    let b2 = bytes.get(pos + 2).copied();

    match (b0, b1, b2) {
        (b';', Some(b';'), Some(b'&')) => Some(3),
        (b'&', Some(b'&'), _)
        | (b'|', Some(b'|'), _)
        | (b'|', Some(b'&'), _)
        | (b';', Some(b';'), _)
        | (b';', Some(b'&'), _) => Some(2),
        (b'&', Some(b'>'), _) => None, // `&>` / `&>>` are redirections, not list operators.
        (b';', _, _) | (b'|', _, _) | (b'&', _, _) | (b'(', _, _) | (b')', _, _) => Some(1),
        _ => None,
    }
}

fn match_redirection_operator(bytes: &[u8], pos: usize) -> Option<(usize, RedirExpect)> {
    // Check bash `&>>` and `&>` first.
    if bytes.get(pos) == Some(&b'&') && bytes.get(pos + 1) == Some(&b'>') {
        if bytes.get(pos + 2) == Some(&b'>') {
            return Some((3, RedirExpect::NormalTarget));
        }
        return Some((2, RedirExpect::NormalTarget));
    }

    // Optional adjacent fd number (all ASCII digits directly followed by `<` or `>`).
    let mut i = pos;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let op_pos = if i > pos && matches!(bytes.get(i), Some(b'<' | b'>')) {
        i
    } else if matches!(bytes.get(pos), Some(b'<' | b'>')) {
        pos
    } else {
        return None;
    };

    let b0 = *bytes.get(op_pos)?;
    let b1 = bytes.get(op_pos + 1).copied();
    let b2 = bytes.get(op_pos + 2).copied();

    let (op_len, expect) = match (b0, b1, b2) {
        (b'<', Some(b'<'), Some(b'<')) => (3, RedirExpect::NormalTarget),
        (b'<', Some(b'<'), Some(b'-')) => (3, RedirExpect::Heredoc { strip_tabs: true }),
        (b'<', Some(b'<'), _) => (2, RedirExpect::Heredoc { strip_tabs: false }),
        (b'<', Some(b'>' | b'&'), _) | (b'>', Some(b'>' | b'&' | b'|'), _) => {
            (2, RedirExpect::NormalTarget)
        }
        (b'<' | b'>', _, _) => (1, RedirExpect::NormalTarget),
        _ => return None,
    };

    Some(((op_pos - pos) + op_len, expect))
}

fn is_word_terminator(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
    )
}

fn lex_word(input: &str, pos: &mut usize) -> Option<LexedWord> {
    let bytes = input.as_bytes();
    let mut text = String::new();
    let mut any_quoted = false;
    let mut quoted_before_eq = false;
    let mut seen_eq = false;
    let mut has_cmd_subst = false;

    while *pos < bytes.len() {
        let b = bytes[*pos];
        if is_word_terminator(b) {
            break;
        }

        match b {
            b'\\' => {
                let next = *bytes.get(*pos + 1)?;
                if next == b'\n' {
                    *pos += 2;
                    continue;
                }
                if next == b'\r' && bytes.get(*pos + 2) == Some(&b'\n') {
                    *pos += 3;
                    continue;
                }
                any_quoted = true;
                if !seen_eq {
                    quoted_before_eq = true;
                }
                *pos += 1;
                let ch = input[*pos..].chars().next()?;
                if ch == '=' {
                    seen_eq = true;
                }
                text.push(ch);
                *pos += ch.len_utf8();
            }
            b'\'' => {
                any_quoted = true;
                if !seen_eq {
                    quoted_before_eq = true;
                }
                *pos += 1;
                let start = *pos;
                while *pos < bytes.len() && bytes[*pos] != b'\'' {
                    *pos += 1;
                }
                if *pos >= bytes.len() {
                    return None;
                }
                let slice = &input[start..*pos];
                if slice.contains('=') {
                    seen_eq = true;
                }
                text.push_str(slice);
                *pos += 1;
            }
            b'"' => {
                any_quoted = true;
                if !seen_eq {
                    quoted_before_eq = true;
                }
                lex_double_quoted(
                    input,
                    pos,
                    Some(&mut text),
                    &mut seen_eq,
                    &mut has_cmd_subst,
                    0,
                )?;
            }
            b'$' => {
                if bytes.get(*pos + 1) == Some(&b'\'') {
                    any_quoted = true;
                    if !seen_eq {
                        quoted_before_eq = true;
                    }
                    lex_ansi_c_quoted(input, pos, Some(&mut text), &mut seen_eq)?;
                } else if bytes.get(*pos + 1) == Some(&b'"') {
                    any_quoted = true;
                    if !seen_eq {
                        quoted_before_eq = true;
                    }
                    *pos += 1;
                    lex_double_quoted(
                        input,
                        pos,
                        Some(&mut text),
                        &mut seen_eq,
                        &mut has_cmd_subst,
                        0,
                    )?;
                } else if bytes.get(*pos + 1) == Some(&b'(') {
                    let start = *pos;
                    *pos += 2;
                    scan_balanced_parens(input, pos, 0)?;
                    text.push_str(&input[start..*pos]);
                    has_cmd_subst = true;
                } else {
                    text.push('$');
                    *pos += 1;
                }
            }
            b'`' => {
                let start = *pos;
                scan_backticks(input, pos)?;
                text.push_str(&input[start..*pos]);
                has_cmd_subst = true;
            }
            _ => {
                let ch = input[*pos..].chars().next()?;
                if ch == '=' {
                    seen_eq = true;
                }
                text.push(ch);
                *pos += ch.len_utf8();
            }
        }
    }

    Some(LexedWord {
        text,
        quoted_before_eq,
        any_quoted,
        has_cmd_subst,
    })
}

fn lex_double_quoted(
    input: &str,
    pos: &mut usize,
    mut text: Option<&mut String>,
    seen_eq: &mut bool,
    has_cmd_subst: &mut bool,
    depth: usize,
) -> Option<()> {
    if depth >= MAX_LEX_NESTING_DEPTH {
        return None;
    }
    let bytes = input.as_bytes();
    // Skip opening `"`.
    *pos += 1;
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'"' => {
                *pos += 1;
                return Some(());
            }
            b'\\' => {
                let next = *bytes.get(*pos + 1)?;
                match next {
                    b'\n' => {
                        *pos += 2;
                    }
                    b'\r' if bytes.get(*pos + 2) == Some(&b'\n') => {
                        *pos += 3;
                    }
                    b'"' | b'\\' | b'$' | b'`' => {
                        if let Some(out) = text.as_deref_mut() {
                            out.push(char::from(next));
                        }
                        *pos += 2;
                    }
                    _ => {
                        if let Some(out) = text.as_deref_mut() {
                            out.push('\\');
                        }
                        *pos += 1;
                    }
                }
            }
            b'$' if bytes.get(*pos + 1) == Some(&b'(') => {
                let start = *pos;
                *pos += 2;
                scan_balanced_parens(input, pos, depth + 1)?;
                if let Some(out) = text.as_deref_mut() {
                    out.push_str(&input[start..*pos]);
                }
                *has_cmd_subst = true;
            }
            b'`' => {
                let start = *pos;
                scan_backticks(input, pos)?;
                if let Some(out) = text.as_deref_mut() {
                    out.push_str(&input[start..*pos]);
                }
                *has_cmd_subst = true;
            }
            _ => {
                let ch = input[*pos..].chars().next()?;
                if ch == '=' {
                    *seen_eq = true;
                }
                if let Some(out) = text.as_deref_mut() {
                    out.push(ch);
                }
                *pos += ch.len_utf8();
            }
        }
    }
    None
}

fn lex_ansi_c_quoted(
    input: &str,
    pos: &mut usize,
    mut text: Option<&mut String>,
    seen_eq: &mut bool,
) -> Option<()> {
    let bytes = input.as_bytes();
    // Skip `$'`.
    *pos += 2;
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'\'' => {
                *pos += 1;
                return Some(());
            }
            b'\\' => {
                *pos += 1;
                let ch = input[*pos..].chars().next()?;
                let decoded = match ch {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    '\\' => '\\',
                    '\'' => '\'',
                    '"' => '"',
                    other => other,
                };
                if decoded == '=' {
                    *seen_eq = true;
                }
                if let Some(out) = text.as_deref_mut() {
                    out.push(decoded);
                }
                *pos += ch.len_utf8();
            }
            _ => {
                let ch = input[*pos..].chars().next()?;
                if ch == '=' {
                    *seen_eq = true;
                }
                if let Some(out) = text.as_deref_mut() {
                    out.push(ch);
                }
                *pos += ch.len_utf8();
            }
        }
    }
    None
}

/// Scans from just after an opening `(` until its matching `)`, respecting
/// nested parentheses, quotes, backslash escapes, and comments.
fn scan_balanced_parens(input: &str, pos: &mut usize, depth: usize) -> Option<()> {
    if depth >= MAX_LEX_NESTING_DEPTH {
        return None;
    }
    let bytes = input.as_bytes();
    let mut paren_depth: usize = 1;
    let mut at_word_start = true;

    while *pos < bytes.len() {
        let b = bytes[*pos];
        match b {
            b'\\' => {
                let _ = *bytes.get(*pos + 1)?;
                *pos += 1;
                let ch = input[*pos..].chars().next()?;
                *pos += ch.len_utf8();
                at_word_start = false;
            }
            b'\'' => {
                *pos += 1;
                while *pos < bytes.len() && bytes[*pos] != b'\'' {
                    *pos += 1;
                }
                if *pos >= bytes.len() {
                    return None;
                }
                *pos += 1;
                at_word_start = false;
            }
            b'"' => {
                let mut dummy_eq = false;
                let mut dummy_subst = false;
                lex_double_quoted(input, pos, None, &mut dummy_eq, &mut dummy_subst, depth + 1)?;
                at_word_start = false;
            }
            b'`' => {
                scan_backticks(input, pos)?;
                at_word_start = false;
            }
            b'$' if bytes.get(*pos + 1) == Some(&b'\'') => {
                let mut dummy_eq = false;
                lex_ansi_c_quoted(input, pos, None, &mut dummy_eq)?;
                at_word_start = false;
            }
            b'#' if at_word_start => {
                while *pos < bytes.len() && bytes[*pos] != b'\n' {
                    *pos += 1;
                }
                at_word_start = true;
            }
            b'(' => {
                paren_depth += 1;
                *pos += 1;
                at_word_start = true;
            }
            b')' => {
                paren_depth -= 1;
                *pos += 1;
                if paren_depth == 0 {
                    return Some(());
                }
                at_word_start = true;
            }
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' => {
                *pos += 1;
                at_word_start = true;
            }
            _ => {
                let ch = input[*pos..].chars().next()?;
                *pos += ch.len_utf8();
                at_word_start = false;
            }
        }
    }
    None
}

/// Scans a backtick command substitution starting at the opening `` ` ``.
fn scan_backticks(input: &str, pos: &mut usize) -> Option<()> {
    let bytes = input.as_bytes();
    // Skip opening `` ` ``.
    *pos += 1;
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'`' => {
                *pos += 1;
                return Some(());
            }
            b'\\' => {
                let _ = *bytes.get(*pos + 1)?;
                *pos += 1;
                let ch = input[*pos..].chars().next()?;
                *pos += ch.len_utf8();
            }
            _ => {
                let ch = input[*pos..].chars().next()?;
                *pos += ch.len_utf8();
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn lex_basic_operators_and_quotes() {
        let cmds =
            lex_simple_commands(r#"FOO=1 BAR="a b" cargo test && echo 'done; not cmd' | wc -l"#)
                .expect("valid shell input");
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].assignments, vec!["FOO=1", "BAR=a b"]);
        assert_eq!(cmds[0].words, vec!["cargo", "test"]);
        assert_eq!(cmds[1].words, vec!["echo", "done; not cmd"]);
        assert_eq!(cmds[2].words, vec!["wc", "-l"]);
    }

    #[test]
    fn lex_subshells_and_grouping() {
        let cmds = lex_simple_commands("(cd crates/app && cargo test) || { echo fail; }")
            .expect("valid subshell and group");
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].words, vec!["cd", "crates/app"]);
        assert_eq!(cmds[1].words, vec!["cargo", "test"]);
        assert_eq!(cmds[2].words, vec!["echo", "fail"]);
    }

    #[test]
    fn lex_comments_and_newlines() {
        let cmds =
            lex_simple_commands("echo foo#bar # cargo test\npytest -q\n").expect("valid comments");
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].words, vec!["echo", "foo#bar"]);
        assert_eq!(cmds[1].words, vec!["pytest", "-q"]);
    }

    #[test]
    fn lex_redirections_do_not_pollute_words() {
        let cmds =
            lex_simple_commands("2>/dev/null make clean > test 2>&1").expect("valid redirections");
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].words, vec!["make", "clean"]);
    }

    #[test]
    fn lex_heredoc_body_is_skipped() {
        let script = "cat <<'EOF'\ncargo test\nnpm test\nEOF\necho ok";
        let cmds = lex_simple_commands(script).expect("valid heredoc");
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].words, vec!["cat"]);
        assert_eq!(cmds[1].words, vec!["echo", "ok"]);

        let tabbed = "cat <<-EOF\n\tcargo test\n\t\tEOF";
        let cmds = lex_simple_commands(tabbed).expect("valid <<- heredoc");
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].words, vec!["cat"]);
    }

    #[test]
    fn lex_command_substitutions_remain_opaque() {
        let cmds = lex_simple_commands("echo $(cargo test) `npm test`").expect("valid cmd subst");
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].words[0], "echo");
        assert_eq!(cmds[0].words[1], "$(cargo test)");
        assert_eq!(cmds[0].words[2], "`npm test`");
    }

    #[test]
    fn lex_rejects_unbalanced_constructs() {
        assert_eq!(lex_simple_commands("echo 'unclosed"), None);
        assert_eq!(lex_simple_commands("echo \"unclosed"), None);
        assert_eq!(lex_simple_commands("echo $(cargo test"), None);
        assert_eq!(lex_simple_commands("echo `cargo test"), None);
        assert_eq!(lex_simple_commands("echo trailing\\"), None);
        assert_eq!(lex_simple_commands("cat <<EOF\ncargo test"), None);
    }

    #[test]
    fn lex_deep_quote_command_subst_nesting_fails_open_without_overflow() {
        let pathological = "\"$(".repeat(20_000);
        assert_eq!(lex_simple_commands(&pathological), None);

        let deep_balanced = format!("{}{}", "\"$(".repeat(100), ")\"".repeat(100));
        assert_eq!(lex_simple_commands(&deep_balanced), None);

        let shallow_balanced = r#"echo "$(echo "hi")""#;
        let cmds = lex_simple_commands(shallow_balanced).expect("moderate nesting succeeds");
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].words, vec!["echo", r#"$(echo "hi")"#]);
    }

    #[test]
    fn lex_quoted_assignment_is_a_command_word() {
        let cmds = lex_simple_commands("'FOO=1' cargo test").expect("valid");
        assert_eq!(cmds.len(), 1);
        assert!(cmds[0].assignments.is_empty());
        assert_eq!(cmds[0].words, vec!["FOO=1", "cargo", "test"]);
    }

    #[test]
    fn shell_quote_if_needed_respects_safe_charset() {
        assert_eq!(
            shell_quote_if_needed("/opt/homebrew/bin/runleash"),
            "/opt/homebrew/bin/runleash"
        );
        assert_eq!(
            shell_quote_if_needed("/tmp/my dir/it's/runleash"),
            "'/tmp/my dir/it'\\''s/runleash'"
        );
        assert_eq!(shell_quote_if_needed(""), "''");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn shell_quote_single_round_trips_through_lexer(
            s in "[^\\x00]{0,120}"
        ) {
            let quoted = shell_quote_single(&s);
            let cmd = format!("echo {quoted}");
            let parsed = lex_simple_commands(&cmd).expect("quoted string must lex cleanly");
            prop_assert_eq!(parsed.len(), 1);
            prop_assert_eq!(parsed[0].words.len(), 2);
            prop_assert_eq!(&parsed[0].words[0], "echo");
            prop_assert_eq!(&parsed[0].words[1], &s);
        }

        #[test]
        fn shell_quote_if_needed_round_trips_through_lexer(
            s in "[^\\x00]{0,120}"
        ) {
            let quoted = shell_quote_if_needed(&s);
            let cmd = format!("echo {quoted}");
            let parsed = lex_simple_commands(&cmd).expect("quoted string must lex cleanly");
            prop_assert_eq!(parsed.len(), 1);
            prop_assert_eq!(parsed[0].words.len(), 2);
            prop_assert_eq!(&parsed[0].words[1], &s);
        }

        #[test]
        fn lexer_never_panics_on_arbitrary_utf8(s in "\\PC{0,200}") {
            let _ = lex_simple_commands(&s);
        }

        #[test]
        fn classify_command_never_panics_on_arbitrary_utf8(s in "\\PC{0,200}") {
            use runleash_core::config::{HookConfig, HookMode};
            use crate::classify::{Classification, classify_command};

            let default_cfg = HookConfig {
                mode: HookMode::Steer,
                extra_heavy: Vec::new(),
                never_heavy: Vec::new(),
            };
            let _ = classify_command(&s, &default_cfg);

            let custom_cfg = HookConfig {
                mode: HookMode::Steer,
                extra_heavy: vec!["just test".to_owned(), "make e2e".to_owned()],
                never_heavy: vec!["npm run dev".to_owned()],
            };
            let _ = classify_command(&s, &custom_cfg);

            // Any command wrapped with `runleash run --shell -- <single-quoted>`
            // must classify as Light so the hook never causes a steer loop.
            let wrapped = format!("runleash run --shell -- {}", shell_quote_single(&s));
            prop_assert_eq!(classify_command(&wrapped, &default_cfg), Classification::Light);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// Section 3.8.3 & 7.2: Quoting round trip through real `/bin/sh -c`
        /// must recover the exact original bytes.
        #[test]
        fn shell_quote_single_round_trips_through_posix_sh(
            s in "[^\\x00]{0,96}"
        ) {
            let quoted = shell_quote_single(&s);
            let script = format!("printf '%s' {quoted}");
            let out = Command::new("/bin/sh")
                .args(["-c", &script])
                .output()
                .expect("run /bin/sh");
            prop_assert!(out.status.success(), "sh failed for script {script:?}");
            prop_assert_eq!(out.stdout, s.as_bytes());
        }
    }
}
