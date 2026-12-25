//! Heavy vs light shell command classifier (section 3.8.4).
//!
//! Precision comes before recall: a wrongly denied light command interrupts work,
//! whereas a missed heavy command can be added via `hook.extra_heavy`.

use std::borrow::Cow;

use runleash_core::config::HookConfig;

use crate::lexer::{is_env_assignment, lex_simple_commands};

/// Result of classifying a shell command string.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Classification {
    Light,
    Heavy,
}

/// Classifies a command string as heavy or light according to section 3.8.4.
#[must_use]
pub fn classify_command(command: &str, config: &HookConfig) -> Classification {
    let Some(simple_commands) = lex_simple_commands(command) else {
        // Unbalanced quotes, unclosed command substitution, or unterminated heredoc:
        // do not analyze; stay silent (Light).
        return Classification::Light;
    };

    for cmd in &simple_commands {
        if classify_simple_command(&cmd.words, config) == Classification::Heavy {
            return Classification::Heavy;
        }
    }

    Classification::Light
}

/// Returns the base name of a program path (the segment after the last `/`).
#[must_use]
pub fn program_basename(word: &str) -> &str {
    match word.rsplit_once('/') {
        Some((_, base)) => base,
        None => word,
    }
}

fn classify_simple_command(raw_words: &[String], config: &HookConfig) -> Classification {
    if raw_words.is_empty() {
        return Classification::Light;
    }

    // `never_heavy` wins even if it matched the unstripped form.
    if matches_any_pattern(raw_words, &config.never_heavy) {
        return Classification::Light;
    }

    let Some(words) = strip_transparent_prefixes(raw_words) else {
        return Classification::Light;
    };
    if words.is_empty() {
        return Classification::Light;
    }

    // Step 4: `runleash run` is skipped, and other `runleash` commands are light.
    if program_basename(&words[0]) == "runleash" {
        return Classification::Light;
    }

    // Step 3: `never_heavy` wins after prefix stripping too.
    if matches_any_pattern(&words, &config.never_heavy) {
        return Classification::Light;
    }

    // Universal exclusions: help, version, and watch modes are never heavy.
    if has_universal_light_flag(&words) {
        return Classification::Light;
    }

    if matches_heavy(&words, &config.extra_heavy) {
        Classification::Heavy
    } else {
        Classification::Light
    }
}

/// Borrowed view of the remaining words while stripping transparent prefixes.
///
/// Using a slice avoids cloning a `Vec<String>` on every stripped prefix (O(N)
/// total work instead of O(N^2)). `HeadOverride` handles attached `python -mMODULE`
/// without allocating inside the loop.
enum StrippedWords<'a> {
    Borrowed(&'a [String]),
    HeadOverride { head: &'a str, tail: &'a [String] },
}

impl<'a> StrippedWords<'a> {
    fn split_first(&self) -> Option<(&'a str, &'a [String])> {
        match *self {
            Self::Borrowed(slice) => slice.split_first().map(|(h, t)| (h.as_str(), t)),
            Self::HeadOverride { head, tail } => Some((head, tail)),
        }
    }

    fn into_cow(self) -> Cow<'a, [String]> {
        match self {
            Self::Borrowed(slice) => Cow::Borrowed(slice),
            Self::HeadOverride { head, tail } => {
                let mut out = Vec::with_capacity(1 + tail.len());
                out.push(head.to_owned());
                out.extend_from_slice(tail);
                Cow::Owned(out)
            }
        }
    }
}

/// Strips transparent prefixes and their known options until none remain (section 3.8.4).
///
/// Returns `None` if a recognized prefix encounters an option not in the table,
/// lacks a required operand, or is a lookup/non-heavy invocation (e.g. `command -v`,
/// `python3` without `-m`).
fn strip_transparent_prefixes(initial: &[String]) -> Option<Cow<'_, [String]>> {
    let mut words = StrippedWords::Borrowed(initial);

    for _ in 0..=initial.len() {
        let (first, rest) = words.split_first()?;
        let base = program_basename(first);

        if base == "env" {
            words = StrippedWords::Borrowed(strip_env(rest)?);
            continue;
        }
        if base == "time" {
            words = StrippedWords::Borrowed(strip_time(rest)?);
            continue;
        }
        if base == "nohup" {
            words = StrippedWords::Borrowed(strip_nohup(rest)?);
            continue;
        }
        if base == "nice" {
            words = StrippedWords::Borrowed(strip_nice(rest)?);
            continue;
        }
        if base == "timeout" || base == "gtimeout" {
            words = StrippedWords::Borrowed(strip_timeout(rest)?);
            continue;
        }
        if base == "command" {
            words = StrippedWords::Borrowed(strip_command_builtin(rest)?);
            continue;
        }
        if base == "npx" || base == "bunx" {
            words = StrippedWords::Borrowed(strip_js_exec(rest)?);
            continue;
        }
        if (base == "pnpm" || base == "yarn") && rest.first().map(String::as_str) == Some("exec") {
            words = StrippedWords::Borrowed(strip_js_exec(rest.get(1..)?)?);
            continue;
        }
        if base == "uv" && rest.first().map(String::as_str) == Some("run") {
            words = StrippedWords::Borrowed(strip_uv_run(rest.get(1..)?)?);
            continue;
        }
        if base == "poetry" && rest.first().map(String::as_str) == Some("run") {
            words = StrippedWords::Borrowed(strip_poetry_run(rest.get(1..)?)?);
            continue;
        }
        if is_python_program(base) {
            words = strip_python_module(rest)?;
            continue;
        }

        return Some(words.into_cow());
    }

    None
}

fn is_python_program(base: &str) -> bool {
    match base.strip_prefix("python") {
        Some(rest) => rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
        None => false,
    }
}

/// `env`: `-i`, `-u NAME`, `--unset=NAME`, `-C DIR`, `--`, and assignments.
/// `-S` and any unknown option stop and return `None` (Light).
fn strip_env(args: &[String]) -> Option<&[String]> {
    let mut i = 0;
    let mut end_of_opts = false;

    while i < args.len() {
        let arg = &args[i];
        if !end_of_opts {
            if arg == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if arg == "-i" {
                i += 1;
                continue;
            }
            if arg == "-u" || arg == "-C" {
                if i + 1 >= args.len() {
                    return None;
                }
                i += 2;
                continue;
            }
            if arg.starts_with("--unset=") {
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                return None;
            }
        }

        if is_env_assignment(arg) {
            i += 1;
            continue;
        }

        return Some(&args[i..]);
    }

    None
}

/// `time`: `-p` (and `--`).
fn strip_time(args: &[String]) -> Option<&[String]> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "-p" {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        break;
    }
    if i >= args.len() {
        None
    } else {
        Some(&args[i..])
    }
}

/// `nohup`: no options in table (allow `--`).
fn strip_nohup(args: &[String]) -> Option<&[String]> {
    let mut i = 0;
    if args.first().map(String::as_str) == Some("--") {
        i = 1;
    } else if args.first().is_some_and(|a| a.starts_with('-')) {
        return None;
    }
    if i >= args.len() {
        None
    } else {
        Some(&args[i..])
    }
}

/// `nice`: `-n N`, `-N`, `--adjustment=N`.
fn strip_nice(args: &[String]) -> Option<&[String]> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "-n" {
            let val = args.get(i + 1)?;
            if !is_signed_int(val) {
                return None;
            }
            i += 2;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-n") {
            if is_signed_int(rest) {
                i += 1;
                continue;
            }
            return None;
        }
        if let Some(rest) = arg.strip_prefix("--adjustment=") {
            if is_signed_int(rest) {
                i += 1;
                continue;
            }
            return None;
        }
        if let Some(rest) = arg.strip_prefix('-') {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                i += 1;
                continue;
            }
            return None;
        }
        break;
    }
    if i >= args.len() {
        None
    } else {
        Some(&args[i..])
    }
}

fn is_signed_int(s: &str) -> bool {
    let digits = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// `timeout` / `gtimeout`: `-k D`, `-s SIG`, `--kill-after=D`, `--signal=SIG`,
/// `--foreground`, `--preserve-status`, `-v`, then the duration.
fn strip_timeout(args: &[String]) -> Option<&[String]> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "-k" || arg == "-s" {
            if i + 1 >= args.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--kill-after=")
            || arg.starts_with("--signal=")
            || arg == "--foreground"
            || arg == "--preserve-status"
            || arg == "-v"
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        break;
    }

    // Consume duration operand.
    let duration = args.get(i)?;
    if !looks_like_timeout_duration(duration) {
        return None;
    }
    i += 1;

    if i >= args.len() {
        None
    } else {
        Some(&args[i..])
    }
}

fn looks_like_timeout_duration(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let core = match s.as_bytes().last().copied() {
        Some(b's' | b'm' | b'h' | b'd') => &s[..s.len() - 1],
        _ => s,
    };
    if core.is_empty() {
        return false;
    }
    let mut saw_digit = false;
    let mut saw_dot = false;
    for b in core.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return false;
        }
    }
    saw_digit
}

/// `command`: `-p` (and `--`). With `-v` or `-V` (or any unknown flag) it is light.
fn strip_command_builtin(args: &[String]) -> Option<&[String]> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "-p" {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        break;
    }
    if i >= args.len() {
        None
    } else {
        Some(&args[i..])
    }
}

/// `npx`, `bunx`, `pnpm exec`, `yarn exec`:
/// `-y`, `--yes`, `--no-install`, `-p PKG`, `--package=PKG`, `--`.
fn strip_js_exec(args: &[String]) -> Option<&[String]> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "-y" || arg == "--yes" || arg == "--no-install" {
            i += 1;
            continue;
        }
        if arg == "-p" {
            if i + 1 >= args.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--package=") {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        break;
    }
    if i >= args.len() {
        None
    } else {
        Some(&args[i..])
    }
}

/// `uv run`: value options (`--extra`, `--group`, `--with`, `--package`, `--project`,
/// `--directory`, `--env-file`, `-p`, `--python`, and their `=` forms), boolean flags
/// (`--all-extras`, `--all-groups`, `--dev`, `--no-dev`, `--frozen`, `--locked`,
/// `--no-sync`, `--isolated`, `-q`), `--`, and `-m MODULE` (where `MODULE` is the program).
fn strip_uv_run(args: &[String]) -> Option<&[String]> {
    const VALUE_OPTS: &[&str] = &[
        "--extra",
        "--group",
        "--with",
        "--package",
        "--project",
        "--directory",
        "--env-file",
        "-p",
        "--python",
    ];
    const BOOL_OPTS: &[&str] = &[
        "--all-extras",
        "--all-groups",
        "--dev",
        "--no-dev",
        "--frozen",
        "--locked",
        "--no-sync",
        "--isolated",
        "-q",
    ];

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "-m" {
            if i + 1 >= args.len() {
                return None;
            }
            return Some(&args[i + 1..]);
        }
        if BOOL_OPTS.contains(&arg.as_str()) {
            i += 1;
            continue;
        }
        if VALUE_OPTS.contains(&arg.as_str()) {
            if i + 1 >= args.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if let Some((opt, _)) = arg.split_once('=') {
            if VALUE_OPTS.contains(&opt) {
                i += 1;
                continue;
            }
        }
        if arg.starts_with('-') {
            return None;
        }
        break;
    }

    if i >= args.len() {
        None
    } else {
        Some(&args[i..])
    }
}

/// `poetry run`: no options skipped.
fn strip_poetry_run(args: &[String]) -> Option<&[String]> {
    let first = args.first()?;
    if first.starts_with('-') {
        return None;
    }
    Some(args)
}

/// `python[0-9.]*`: `-u`, `-B`, `-I`, `-E`, `-s`, `-O`, `-W X`, `-X X`, then `-m MODULE`.
/// Without `-m` the command is light (`None`).
fn strip_python_module(args: &[String]) -> Option<StrippedWords<'_>> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-m" {
            if i + 1 >= args.len() {
                return None;
            }
            return Some(StrippedWords::Borrowed(&args[i + 1..]));
        }
        if let Some(module) = arg.strip_prefix("-m") {
            if !module.is_empty() {
                return Some(StrippedWords::HeadOverride {
                    head: module,
                    tail: &args[i + 1..],
                });
            }
            return None;
        }
        if matches!(arg.as_str(), "-u" | "-B" | "-I" | "-E" | "-s" | "-O") {
            i += 1;
            continue;
        }
        if arg == "-W" || arg == "-X" {
            if i + 1 >= args.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if (arg.starts_with("-W") || arg.starts_with("-X")) && arg.len() > 2 {
            i += 1;
            continue;
        }
        return None;
    }
    None
}

/// Universal exclusions: `--help`, `-h`, `--version`, and watch flags are never heavy
/// for any program in the list (section 3.8.4).
fn has_universal_light_flag(words: &[String]) -> bool {
    let mut after_double_dash = false;
    for arg in words.iter().skip(1) {
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        // Watch flags can appear after `--` in wrappers like `npm test -- --watch`.
        if matches!(
            arg.as_str(),
            "--watch" | "--watchAll" | "--watch-all" | "--watch-files" | "--watch-stdin"
        ) || arg.starts_with("--watch=")
        {
            return true;
        }
        if !after_double_dash && matches!(arg.as_str(), "--help" | "-h" | "--version") {
            return true;
        }
    }
    false
}

fn matches_heavy(words: &[String], patterns: &[String]) -> bool {
    let Some(first) = words.first() else {
        return false;
    };
    let prog = program_basename(first);
    let args = &words[1..];

    // A tool that defaults to heavy is light only for an explicit exclusion.
    // Return its decision directly so a broad custom pattern cannot undo it.
    let builtin = match prog {
        "cargo" => is_heavy_cargo(args),
        "npm" | "pnpm" | "yarn" | "bun" => match js_script_name(prog, args) {
            Some(name) if is_dev_script(name) => return false,
            Some(name) => is_heavy_script_name(name),
            None => false,
        },
        "jest" => return !has_short_watch_flag(args),
        "vitest" => return is_heavy_vitest(args),
        "playwright" => first_positional_after_flags(args) == Some("test"),
        "cypress" => first_positional_after_flags(args) == Some("run"),
        "tsc" => return !has_short_watch_flag(args) && !args.iter().any(|a| a == "-v"),
        "eslint" => return !args.iter().any(|a| a == "-v"),
        "webpack" => return is_heavy_webpack(args),
        "vite" if has_short_watch_flag(args) => return false,
        // Vite treats a positional root such as `.` or `apps/web` as a dev server.
        "vite" => return first_positional_after_flags(args) == Some("build"),
        "next" | "nx" => match first_positional_after_flags(args) {
            Some("run-many") if prog == "nx" => return is_heavy_nx(args),
            Some("build") => prog != "nx",
            Some(name) if is_dev_script(name) => return false,
            _ => false,
        },
        "turbo" => match turbo_run_rule(args) {
            Some(heavy) => return heavy,
            None => false,
        },
        "node" => is_heavy_node(args),
        "pytest" | "tox" | "nox" | "mypy" => return !args.iter().any(|a| a == "-V"),
        "go" => matches!(
            args.first().map(String::as_str),
            Some("build" | "test" | "vet")
        ),
        "cmake" => is_heavy_cmake(args),
        "bazel" => is_heavy_bazel(args),
        "make" | "gmake" => return is_heavy_make(words, patterns),
        "ninja" => return is_heavy_ninja(args),
        "mvn" | "mvnw" => return is_heavy_mvn(args),
        "gradle" | "gradlew" => return is_heavy_gradle(args),
        _ => false,
    };
    builtin || matches_any_pattern(words, patterns)
}

fn has_short_watch_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "-w")
}

fn first_positional_after_flags(args: &[String]) -> Option<&str> {
    for arg in args {
        if arg == "--" {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.as_str());
    }
    None
}

fn is_heavy_cargo(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg.starts_with('+') {
            // Toolchain override like `+nightly` or `+1.85`.
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--color" | "--config" | "-C" | "-Z" | "--manifest-path"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--color=")
            || arg.starts_with("--config=")
            || arg.starts_with("--manifest-path=")
            || arg.starts_with("-C")
            || arg.starts_with("-Z")
            || matches!(
                arg.as_str(),
                "-v" | "-vv"
                    | "-q"
                    | "--quiet"
                    | "--verbose"
                    | "--frozen"
                    | "--locked"
                    | "--offline"
            )
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return false;
        }
        return matches!(
            arg.as_str(),
            "build" | "test" | "check" | "clippy" | "doc" | "bench" | "nextest"
        );
    }
    false
}

fn js_script_name<'a>(prog: &str, args: &'a [String]) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            return None;
        }
        if matches!(
            arg.as_str(),
            "--prefix" | "--dir" | "-C" | "--cwd" | "--filter" | "-F" | "--workspace" | "-w"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--prefix=")
            || arg.starts_with("--dir=")
            || arg.starts_with("--cwd=")
            || arg.starts_with("--filter=")
            || arg.starts_with("--workspace=")
            || matches!(
                arg.as_str(),
                "-s" | "--silent" | "-r" | "--recursive" | "--if-present"
            )
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        break;
    }

    let sub = args.get(i)?.as_str();

    if sub == "run" || sub == "run-script" {
        let mut j = i + 1;
        while j < args.len() {
            let a = &args[j];
            if matches!(a.as_str(), "-s" | "--silent" | "--if-present") {
                j += 1;
                continue;
            }
            if a.starts_with('-') {
                return None;
            }
            return Some(a);
        }
        return None;
    }

    // `pnpm`/`yarn` allow running package scripts directly without `run`,
    // and `bun build` is a built-in bundler.
    let direct = matches!(prog, "pnpm" | "yarn")
        || sub == "test"
        || (prog == "bun" && sub == "build")
        || is_dev_script(sub);
    direct.then_some(sub)
}

/// Matches script names `test`, `build`, `lint`, `typecheck`, `check` and suffixes
/// like `test:unit` or `build-prod` after excluding watch/dev/serve variants.
fn is_heavy_script_name(name: &str) -> bool {
    const BASES: &[&str] = &["test", "build", "lint", "typecheck", "check"];

    for base in BASES {
        if name == *base {
            return true;
        }
        if let Some(rest) = name.strip_prefix(base) {
            if rest.starts_with([':', '-', '_', '.']) && rest.len() > 1 {
                return true;
            }
        }
    }
    false
}

fn is_dev_script(name: &str) -> bool {
    name.split([':', '-', '_', '.'])
        .any(|s| matches!(s, "watch" | "dev" | "serve" | "preview" | "start"))
}

fn is_heavy_vitest(args: &[String]) -> bool {
    if has_short_watch_flag(args) {
        return false;
    }
    if let Some(sub) = first_positional_after_flags(args) {
        if matches!(sub, "watch" | "dev") {
            return false;
        }
    }
    true
}

fn is_heavy_webpack(args: &[String]) -> bool {
    if has_short_watch_flag(args) {
        return false;
    }
    if let Some(sub) = first_positional_after_flags(args) {
        if matches!(
            sub,
            "serve" | "s" | "watch" | "w" | "info" | "help" | "version"
        ) {
            return false;
        }
    }
    true
}

/// A recognized `turbo run` is definitive. Other subcommands can have custom rules.
fn turbo_run_rule(args: &[String]) -> Option<bool> {
    const VALUE_OPTS: &[&str] = &[
        "--filter",
        "-F",
        "--cwd",
        "--concurrency",
        "--output-logs",
        "--env-mode",
    ];

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            return None;
        }
        if VALUE_OPTS.contains(&arg.as_str()) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    match args.get(i)?.as_str() {
        "run" => {}
        "dev" | "watch" | "serve" | "start" => return Some(false),
        _ => return None,
    }
    let mut tasks = Vec::new();
    let mut j = i + 1;
    while j < args.len() {
        let arg = &args[j];
        if arg == "--" {
            break;
        }
        if VALUE_OPTS.contains(&arg.as_str()) {
            j += 2;
            continue;
        }
        if arg.starts_with('-') {
            j += 1;
            continue;
        }
        tasks.push(arg.as_str());
        j += 1;
    }
    // `turbo run dev` / `turbo run serve` / `turbo run watch` are dev servers or watch modes.
    let heavy = tasks
        .iter()
        .any(|t| !matches!(*t, "dev" | "serve" | "watch" | "start" | "clean" | "help"));
    Some(heavy)
}

fn is_heavy_nx(args: &[String]) -> bool {
    for (idx, arg) in args.iter().enumerate() {
        if let Some(target) = arg
            .strip_prefix("--target=")
            .or_else(|| arg.strip_prefix("-t="))
        {
            if matches!(target, "dev" | "serve" | "watch" | "start") {
                return false;
            }
        }
        if (arg == "--target" || arg == "-t")
            && args
                .get(idx + 1)
                .is_some_and(|t| matches!(t.as_str(), "dev" | "serve" | "watch" | "start"))
        {
            return false;
        }
    }
    true
}

fn is_heavy_node(args: &[String]) -> bool {
    const VALUE_OPTS: &[&str] = &[
        "-e",
        "--eval",
        "-p",
        "--print",
        "-r",
        "--require",
        "--import",
        "--loader",
        "-C",
        "--conditions",
        "--env-file",
        "--test-name-pattern",
        "--test-reporter",
        "--test-reporter-destination",
        "--test-concurrency",
        "--test-timeout",
    ];

    let mut i = 0;
    let mut saw_test = false;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--test" {
            saw_test = true;
            i += 1;
            continue;
        }
        if VALUE_OPTS.contains(&arg.as_str()) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        // First positional argument (the script path) stops scanning node options.
        break;
    }
    saw_test
}

fn is_heavy_cmake(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--build" {
            return true;
        }
    }
    false
}

fn is_heavy_bazel(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            return false;
        }
        if arg.starts_with('-') {
            continue;
        }
        return matches!(arg.as_str(), "build" | "test");
    }
    false
}

/// Parsed result of scanning `make` / `gmake` arguments.
struct MakeParse {
    dry_run_or_query: bool,
    targets: Vec<String>,
}

fn parse_make_args(args: &[String]) -> MakeParse {
    const LONG_VALUE_OPTS: &[&str] = &[
        "--directory",
        "--file",
        "--makefile",
        "--include-dir",
        "--old-file",
        "--assume-old",
        "--what-if",
        "--new-file",
        "--assume-new",
        "--eval",
    ];
    const LONG_OPT_VALUE_OPTS: &[&str] = &["--jobs", "--load-average"];

    let mut targets = Vec::new();
    let mut i = 0;
    let mut end_of_opts = false;

    while i < args.len() {
        let arg = &args[i];
        if !end_of_opts {
            if arg == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if matches!(
                arg.as_str(),
                "--dry-run" | "--just-print" | "--recon" | "--question" | "--help" | "--version"
            ) {
                return MakeParse {
                    dry_run_or_query: true,
                    targets,
                };
            }
            if LONG_VALUE_OPTS.contains(&arg.as_str()) {
                i += 2;
                continue;
            }
            if LONG_OPT_VALUE_OPTS.contains(&arg.as_str()) {
                if args
                    .get(i + 1)
                    .is_some_and(|next| next.bytes().next().is_some_and(|b| b.is_ascii_digit()))
                {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if arg.starts_with("--") {
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                let bytes = arg.as_bytes();
                let mut k = 1;
                let mut consume_next = false;
                let mut consume_next_if_digit = false;

                while k < bytes.len() {
                    match bytes[k] {
                        b'n' | b'q' | b'h' | b'v' => {
                            return MakeParse {
                                dry_run_or_query: true,
                                targets,
                            };
                        }
                        b'C' | b'f' | b'I' | b'o' | b'W' | b'E' | b'm' => {
                            if k + 1 == bytes.len() {
                                consume_next = true;
                            }
                            break;
                        }
                        b'j' | b'l' => {
                            if k + 1 == bytes.len() {
                                consume_next_if_digit = true;
                                break;
                            }
                            if bytes[k + 1].is_ascii_digit() || bytes[k + 1] == b'.' {
                                break;
                            }
                            k += 1;
                        }
                        _ => {
                            k += 1;
                        }
                    }
                }

                let should_consume_next = consume_next
                    || (consume_next_if_digit
                        && args.get(i + 1).is_some_and(|next| {
                            next.bytes().next().is_some_and(|b| b.is_ascii_digit())
                        }));
                i += if should_consume_next { 2 } else { 1 };
                continue;
            }
        }

        if is_make_assignment(arg) {
            i += 1;
            continue;
        }

        targets.push(arg.clone());
        i += 1;
    }

    MakeParse {
        dry_run_or_query: false,
        targets,
    }
}

fn is_make_assignment(arg: &str) -> bool {
    let Some((lhs, _)) = arg.split_once('=') else {
        return false;
    };
    let trimmed = lhs
        .strip_suffix(['+', ':', '?', '!'])
        .unwrap_or(lhs)
        .trim_end();
    !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn is_heavy_make(words: &[String], patterns: &[String]) -> bool {
    let parsed = parse_make_args(&words[1..]);
    if parsed.dry_run_or_query {
        return false;
    }
    if parsed.targets.is_empty() || parsed.targets.iter().any(|t| is_heavy_make_target(t)) {
        return true;
    }
    if parsed.targets.iter().all(|t| is_dev_script(t)) {
        return false;
    }
    matches_extra_make_target(words, &parsed.targets, patterns)
}

fn is_heavy_make_target(target: &str) -> bool {
    const HEAVY_TARGETS: &[&str] = &[
        "all",
        "build",
        "test",
        "tests",
        "check",
        "lint",
        "typecheck",
        "bench",
        "coverage",
        "ci",
    ];
    const LIGHT_SUFFIX_SEGMENTS: &[&str] =
        &["watch", "dev", "serve", "clean", "help", "fmt", "format"];

    if target
        .split(['-', '_', ':', '.'])
        .any(|seg| LIGHT_SUFFIX_SEGMENTS.contains(&seg))
    {
        return false;
    }

    for base in HEAVY_TARGETS {
        if target == *base {
            return true;
        }
        if let Some(rest) = target.strip_prefix(base) {
            if rest.starts_with(['-', '_', ':', '.']) && rest.len() > 1 {
                return true;
            }
        }
    }
    false
}

const LIGHT_BUILD_GOALS: &[&str] = &[
    "clean",
    "help",
    "tasks",
    "dependencies",
    "projects",
    "properties",
];

fn is_heavy_ninja(args: &[String]) -> bool {
    let mut targets = Vec::new();
    let mut i = 0;
    let mut end_of_opts = false;

    while i < args.len() {
        let arg = &args[i];
        if !end_of_opts {
            if arg == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if arg == "--version" || arg == "--help" {
                return false;
            }
            if arg.starts_with("--") {
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                let bytes = arg.as_bytes();
                let mut k = 1;
                let mut consume_next = false;
                while k < bytes.len() {
                    match bytes[k] {
                        b'n' | b't' | b'h' => return false,
                        b'C' | b'f' | b'j' | b'k' | b'l' | b'd' | b'w' => {
                            if k + 1 == bytes.len() {
                                consume_next = true;
                            }
                            break;
                        }
                        _ => k += 1,
                    }
                }
                i += if consume_next { 2 } else { 1 };
                continue;
            }
        }

        targets.push(arg.as_str());
        i += 1;
    }

    if targets.is_empty() {
        return true;
    }
    !targets.iter().all(|t| LIGHT_BUILD_GOALS.contains(t))
}

fn is_heavy_mvn(args: &[String]) -> bool {
    const VALUE_OPTS: &[&str] = &[
        "-f",
        "--file",
        "-pl",
        "--projects",
        "-P",
        "--activate-profiles",
        "-s",
        "--settings",
        "-gs",
        "--global-settings",
        "-t",
        "--toolchains",
        "-l",
        "--log-file",
        "-T",
        "--threads",
        "-rf",
        "--resume-from",
    ];

    let mut goals = Vec::new();
    let mut i = 0;
    let mut end_of_opts = false;

    while i < args.len() {
        let arg = &args[i];
        if !end_of_opts {
            if arg == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if matches!(arg.as_str(), "-v" | "--version" | "-h" | "--help") {
                return false;
            }
            if VALUE_OPTS.contains(&arg.as_str()) {
                i += 2;
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
        }
        goals.push(arg.as_str());
        i += 1;
    }

    if goals.is_empty() {
        return true;
    }
    !goals.iter().all(|g| LIGHT_BUILD_GOALS.contains(g))
}

fn is_heavy_gradle(args: &[String]) -> bool {
    const VALUE_OPTS: &[&str] = &[
        "-p",
        "--project-dir",
        "-b",
        "--build-file",
        "-c",
        "--settings-file",
        "-g",
        "--gradle-user-home",
        "-I",
        "--init-script",
        "-x",
        "--exclude-task",
        "-P",
        "--project-prop",
        "-D",
        "--system-prop",
        "--max-workers",
        "--console",
        "--warning-mode",
    ];

    let mut tasks = Vec::new();
    let mut i = 0;
    let mut end_of_opts = false;

    while i < args.len() {
        let arg = &args[i];
        if !end_of_opts {
            if arg == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if matches!(
                arg.as_str(),
                "--dry-run" | "-m" | "-v" | "--version" | "-h" | "--help"
            ) {
                return false;
            }
            if VALUE_OPTS.contains(&arg.as_str()) {
                i += 2;
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
        }
        let task_name = arg.rsplit(':').next().unwrap_or(arg.as_str());
        tasks.push(task_name);
        i += 1;
    }

    if tasks.is_empty() {
        return true;
    }
    !tasks.iter().all(|t| LIGHT_BUILD_GOALS.contains(t))
}

fn matches_any_pattern(words: &[String], patterns: &[String]) -> bool {
    for pattern in patterns {
        let pat_words = parse_pattern_words(pattern);
        if pat_words.is_empty() {
            continue;
        }
        if pattern_matches_words(&pat_words, words) {
            return true;
        }
    }
    false
}

fn matches_extra_make_target(words: &[String], targets: &[String], patterns: &[String]) -> bool {
    for pattern in patterns {
        let pat_words = parse_pattern_words(pattern);
        if pat_words.is_empty() {
            continue;
        }
        // Allow options between `make` and a custom heavy target (e.g. `make -j4 e2e`).
        if matches!(pat_words[0].as_str(), "make" | "gmake")
            && pat_words.len() == 2
            && !pat_words[1].starts_with('-')
            && targets.contains(&pat_words[1])
        {
            return true;
        }

        if pattern_matches_words(&pat_words, words) {
            return true;
        }
    }
    false
}

fn parse_pattern_words(pattern: &str) -> Vec<String> {
    if let Some(cmds) = lex_simple_commands(pattern) {
        if let Some(first) = cmds.into_iter().next() {
            if !first.words.is_empty() {
                return first.words;
            }
        }
    }
    pattern.split_whitespace().map(str::to_owned).collect()
}

fn pattern_matches_words(pat: &[String], words: &[String]) -> bool {
    if pat.is_empty() || words.len() < pat.len() {
        return false;
    }
    let p0 = &pat[0];
    let w0 = &words[0];
    let prog_matches = if p0.contains('/') {
        w0 == p0
    } else {
        program_basename(w0) == p0
    };
    if !prog_matches {
        return false;
    }
    words[1..pat.len()] == pat[1..]
}

#[cfg(test)]
mod tests {
    use runleash_core::config::HookMode;

    use super::*;

    fn default_hook_config() -> HookConfig {
        HookConfig {
            mode: HookMode::Steer,
            extra_heavy: Vec::new(),
            never_heavy: Vec::new(),
        }
    }

    #[test]
    fn required_spec_heavy_and_light_examples() {
        let cfg = default_hook_config();

        // Section 7.2 explicit heavy cases.
        for cmd in [
            "python3 -m pytest",
            ".venv/bin/python3.12 -m pytest",
            "timeout -k 5 600 cargo test",
            "env -u X pytest",
            "nice -n 10 cargo test",
            "uv run --extra dev pytest",
            "runleash check && cargo test",
            "runleash run -- npm run lint; npm test",
        ] {
            assert_eq!(
                classify_command(cmd, &cfg),
                Classification::Heavy,
                "expected Heavy for: {cmd}"
            );
        }

        // Section 7.2 explicit light cases.
        for cmd in [
            "make clean",
            "make help",
            "make fmt",
            "make -n test",
            "make dev",
            "command -v pytest",
            "python3 -m venv x",
        ] {
            assert_eq!(
                classify_command(cmd, &cfg),
                Classification::Light,
                "expected Light for: {cmd}"
            );
        }
    }

    #[test]
    fn extra_heavy_and_never_heavy_precedence() {
        let cfg = HookConfig {
            mode: HookMode::Steer,
            extra_heavy: vec!["just test".to_owned(), "make e2e".to_owned()],
            never_heavy: vec!["cargo test".to_owned(), "npm run dev".to_owned()],
        };

        assert_eq!(classify_command("just test", &cfg), Classification::Heavy);
        assert_eq!(
            classify_command("env FOO=1 just test --verbose", &cfg),
            Classification::Heavy
        );
        assert_eq!(
            classify_command("just test --help", &cfg),
            Classification::Light
        );
        assert_eq!(classify_command("make e2e", &cfg), Classification::Heavy);
        assert_eq!(
            classify_command("make -j4 e2e", &cfg),
            Classification::Heavy
        );
        assert_eq!(classify_command("make -n e2e", &cfg), Classification::Light);

        // `never_heavy` overrides built-in heavy rules.
        assert_eq!(
            classify_command("cargo test --workspace", &cfg),
            Classification::Light
        );
        assert_eq!(
            classify_command("env RUST_LOG=debug cargo test", &cfg),
            Classification::Light
        );
        assert_eq!(classify_command("npm run dev", &cfg), Classification::Light);
        // Compound command where second command is not in `never_heavy`.
        assert_eq!(
            classify_command("cargo test && pytest", &cfg),
            Classification::Heavy
        );
    }

    #[test]
    fn array_elements_are_data_but_following_commands_are_still_checked() {
        let cfg = default_hook_config();
        for cmd in [
            "commands=(pytest)",
            "commands+=(cargo test)",
            "declare -a cmds=(pytest ')' \"$(echo x)\")",
            "commands=(pytest",
        ] {
            assert_eq!(classify_command(cmd, &cfg), Classification::Light, "{cmd}");
        }
        assert_eq!(
            classify_command("commands=(pytest); (cargo test)", &cfg),
            Classification::Heavy
        );
    }

    #[test]
    fn extra_heavy_respects_tool_exclusions() {
        let mut cfg = default_hook_config();
        for (program, cmd) in [
            ("ninja", "ninja -n"),
            ("ninja", "ninja -C out -t targets"),
            ("gradle", "gradle --dry-run test"),
            ("gradlew", "./gradlew -m build"),
            ("vitest", "npx vitest watch"),
            ("vite", "vite ."),
            ("vite", "npx vite apps/web"),
            ("webpack", "webpack serve"),
            ("tsc", "tsc -w"),
            ("npm run", "npm run test:watch"),
            ("make", "make test-watch"),
            ("turbo", "turbo run dev"),
            ("nx", "nx run-many --target=serve"),
        ] {
            cfg.extra_heavy = vec![program.to_owned()];
            assert_eq!(classify_command(cmd, &cfg), Classification::Light, "{cmd}");
        }
        cfg.extra_heavy = vec!["vite".to_owned()];
        assert_eq!(
            classify_command("vite build .", &cfg),
            Classification::Heavy
        );
        cfg.extra_heavy = vec!["npm run".to_owned()];
        let custom = "npm run e2e -- --profile dev";
        assert_eq!(classify_command(custom, &cfg), Classification::Heavy);
    }

    #[test]
    fn already_wrapped_runleash_run_is_light() {
        let cfg = default_hook_config();
        for cmd in [
            "runleash run -- cargo test",
            "runleash run --shell -- 'cargo test && npm test'",
            "/opt/homebrew/bin/runleash run -- pytest",
            "env FOO=1 /usr/local/bin/runleash run -- make",
            "runleash run -- cargo test | tee test.log",
            "runleash check",
            "runleash status --json",
            "runleash prune",
        ] {
            assert_eq!(
                classify_command(cmd, &cfg),
                Classification::Light,
                "expected Light for: {cmd}"
            );
        }
    }

    #[test]
    fn only_unwrapped_stages_make_a_pipeline_heavy() {
        let cfg = default_hook_config();
        let heavy = "cat app.js | eslint --stdin 2>&1 | tee 'lint | report'";
        let wrapped = "cat app.js | runleash run -- eslint --stdin 2>&1 | tee 'lint | report'";
        assert_eq!(classify_command(heavy, &cfg), Classification::Heavy);
        assert_eq!(classify_command(wrapped, &cfg), Classification::Light);
    }

    #[test]
    fn quoted_search_terms_do_not_start_commands() {
        let cfg = default_hook_config();
        let cmd = r#"git log --grep='fix | pytest' | grep -F "npm test && make""#;
        assert_eq!(classify_command(cmd, &cfg), Classification::Light);
    }

    #[test]
    fn env_prefix_preserves_quoted_script_names_and_watch_exclusions() {
        let cfg = default_hook_config();
        let prefix = r#"CI=1 /usr/bin/env -u DEBUG -C "web app" NOTE='idle | pytest'"#;
        let build = format!("{prefix} npm run 'build:prod'");
        let watch = format!("{prefix} npm run 'build:watch'");
        assert_eq!(classify_command(&build, &cfg), Classification::Heavy);
        assert_eq!(classify_command(&watch, &cfg), Classification::Light);
    }

    #[test]
    fn nested_subshells_are_checked_but_command_substitutions_stay_opaque() {
        let cfg = default_hook_config();
        let grouped = "(cd api && (cd tests && pytest -k 'a or b'))";
        let captured = r#"printf '%s\n' "$(cd api && (cd tests && pytest -k 'a or b'))""#;
        assert_eq!(classify_command(grouped, &cfg), Classification::Heavy);
        assert_eq!(classify_command(captured, &cfg), Classification::Light);
    }

    #[test]
    fn malformed_pipeline_tail_fails_open_even_after_a_heavy_stage() {
        let cfg = default_hook_config();
        let cmd = "pytest -q | tee 'unfinished";
        assert_eq!(classify_command(cmd, &cfg), Classification::Light);
    }

    /// Section 7.2: Corpus of at least 200 commands labelled heavy or light.
    /// Zero light commands may be denied (100% precision), and at least 95% of
    /// heavy commands must be detected.
    #[test]
    fn precision_over_recall_corpus_over_200_commands() {
        let cfg = default_hook_config();

        let heavy_corpus: &[&str] = &[
            // Cargo (15)
            "cargo build",
            "cargo build --release",
            "cargo test",
            "cargo test --workspace --all-targets",
            "cargo check",
            "cargo clippy -- -D warnings",
            "cargo doc --no-deps",
            "cargo bench",
            "cargo nextest run",
            "cargo +nightly test",
            "cargo --locked build",
            "cargo -q check --all-features",
            "RUSTFLAGS=-Dwarnings cargo test",
            "/usr/local/bin/cargo build",
            "cargo --manifest-path crates/app/Cargo.toml test",
            // npm / pnpm / yarn / bun (20)
            "npm test",
            "npm run test",
            "npm run test:unit",
            "npm run test:e2e",
            "npm run build",
            "npm run build:prod",
            "npm run lint",
            "npm run lint:fix",
            "npm run typecheck",
            "npm run check",
            "npm --prefix web test",
            "pnpm test",
            "pnpm run build",
            "pnpm build",
            "pnpm lint",
            "pnpm -r test",
            "yarn test",
            "yarn run typecheck",
            "bun test",
            "bun run build",
            // JS/TS tools (20)
            "jest",
            "jest --runInBand",
            "vitest",
            "vitest run",
            "playwright test",
            "playwright test tests/login.spec.ts",
            "cypress run",
            "cypress run --headless",
            "tsc",
            "tsc --noEmit",
            "eslint .",
            "eslint src/ --max-warnings=0",
            "webpack",
            "webpack --mode production",
            "next build",
            "vite build",
            "turbo run build",
            "turbo run test lint",
            "nx run-many --target=test",
            "node --test",
            // Python tools (12)
            "pytest",
            "pytest -q tests/",
            "tox",
            "tox -e py312",
            "nox",
            "nox -s tests",
            "mypy src/",
            "mypy --strict .",
            "python -m pytest",
            "python3 -m pytest -k smoke",
            ".venv/bin/python3.12 -m mypy src",
            "python3 -u -B -W ignore -m pytest",
            // Go, CMake, Bazel (10)
            "go build ./...",
            "go test ./...",
            "go test -v -race ./pkg/...",
            "go vet ./...",
            "cmake --build build",
            "cmake --build build --parallel 8",
            "bazel build //...",
            "bazel test //src/...",
            "bazel --output_base=/tmp/b test //...",
            "node --test tests/unit.test.mjs",
            // make / gmake (15)
            "make",
            "gmake",
            "make -j8",
            "make -C subdir",
            "make -f Custom.mk",
            "make CC=clang V=1",
            "make all",
            "make build",
            "make test",
            "make tests",
            "make test-unit",
            "make check",
            "make lint",
            "make typecheck",
            "make coverage",
            // ninja / mvn / gradle (12)
            "ninja",
            "ninja -C build",
            "ninja -C build all",
            "mvn test",
            "mvn clean test",
            "mvn -B -DskipTests package",
            "gradle test",
            "gradle check",
            "./gradlew build",
            "./gradlew clean test",
            "./gradlew :app:test",
            "make ci",
            // Transparent prefixes & compound commands (20)
            "env -i PATH=/usr/bin cargo test",
            "env -u RUST_LOG pytest",
            "env --unset=CI npm test",
            "env -C crates/foo cargo check",
            "time cargo build",
            "time -p pytest",
            "nohup cargo test",
            "nice -n 10 cargo test",
            "nice -5 pytest",
            "nice --adjustment=15 make test",
            "timeout 600 cargo test",
            "timeout -k 5 -s TERM 10m pytest",
            "gtimeout --foreground --preserve-status 300 npm test",
            "command -p cargo test",
            "npx -y jest",
            "bunx --no-install vitest run",
            "pnpm exec tsc --noEmit",
            "yarn exec playwright test",
            "uv run --extra dev --frozen pytest",
            "poetry run mypy src",
            // Compound / subshells / pipelines (12)
            "cd backend && pytest",
            "(cd frontend && npm run build)",
            "{ cd api && go test ./...; }",
            "git status && cargo clippy",
            "cargo test | tee out.log",
            "runleash check && cargo test",
            "runleash run -- npm run lint; npm test",
            "echo starting\ncargo build --release",
            "uv run -m pytest tests/",
            "env FOO=1 time nice -n 5 timeout 60 cargo test",
            "2>/dev/null cargo test > out.log 2>&1",
            "! cargo test",
        ];

        let light_corpus: &[&str] = &[
            // Basic shell / git / inspection (30)
            "ls -la",
            "pwd",
            "cd crates/runleash",
            "echo hello world",
            "echo 'cargo test'",
            "echo \"npm test && pytest\"",
            "printf '%s\\n' 'cargo build'",
            "cat Cargo.toml",
            "head -n 20 README.md",
            "tail -f app.log",
            "rg 'cargo test' docs/",
            "grep -rn pytest src/",
            "find . -name '*.rs'",
            "git status",
            "git diff",
            "git log -n 10 --oneline",
            "git checkout -b feat/test",
            "git commit -m 'run cargo test'",
            "git push origin feat/x",
            "git worktree list",
            "mkdir -p tmp/out",
            "cp a.txt b.txt",
            "mv a.txt b.txt",
            "rm -f tmp.log",
            "touch foo",
            "chmod +x script.sh",
            "which pytest",
            "command -v pytest",
            "command -V cargo",
            "type cargo",
            // Cargo light commands (12)
            "cargo fmt",
            "cargo fmt --all --check",
            "cargo clean",
            "cargo metadata --no-deps",
            "cargo tree",
            "cargo version",
            "cargo --version",
            "cargo --help",
            "cargo test --help",
            "cargo build -h",
            "cargo check --version",
            "cargo search serde",
            // JS/TS light commands, dev servers, watch modes (24)
            "npm --version",
            "npm --help",
            "npm test --help",
            "npm test -- --watch",
            "npm run dev",
            "npm run start",
            "npm run serve",
            "npm run format",
            "npm run clean",
            "npm run test:watch",
            "npm run build:watch",
            "pnpm dev",
            "pnpm run dev",
            "pnpm install",
            "yarn dev",
            "yarn run watch",
            "bun run dev",
            "jest --watch",
            "jest --watchAll",
            "jest -w",
            "vitest watch",
            "vitest --watch",
            "vitest -w",
            "tsc --watch",
            // More JS/TS light commands (15)
            "tsc -w",
            "tsc --version",
            "tsc -v",
            "eslint --version",
            "eslint -v",
            "webpack serve",
            "webpack --watch",
            "webpack -w",
            "next dev",
            "next start",
            "vite",
            "vite dev",
            "vite preview",
            "vite build --watch",
            "turbo run dev",
            // More JS/TS & Node light (8)
            "nx run-many --target=dev",
            "nx run-many --target=serve",
            "cypress open",
            "playwright install",
            "node index.js",
            "node -e 'console.log(1)'",
            "node script.js --test",
            "node --test --watch",
            // Python light commands (12)
            "python3 script.py",
            "python3 -c 'print(1)'",
            "python3 -m venv .venv",
            "python3 -m http.server 8000",
            "python3 -m json.tool data.json",
            "python3 -m pytest --help",
            "pytest --help",
            "pytest --version",
            "mypy --version",
            "uv run python script.py",
            "uv run --help",
            "poetry run --help",
            // Go, CMake, Bazel light (10)
            "go fmt ./...",
            "go version",
            "go env",
            "go mod tidy",
            "go list ./...",
            "go test --help",
            "cmake -B build -S .",
            "cmake --version",
            "bazel query //...",
            "bazel clean",
            // make / gmake light targets & dry-run (18)
            "make clean",
            "make help",
            "make fmt",
            "make format",
            "make dev",
            "make serve",
            "make watch",
            "make test-watch",
            "make docs",
            "make deploy",
            "make unknown-target",
            "make -n",
            "make -n test",
            "make -nB all",
            "make --dry-run build",
            "make --just-print test",
            "make --recon all",
            "make -q test",
            // make more light + ninja/mvn/gradle light (15)
            "make --question check",
            "make -C sub clean",
            "make clean > test",
            "gmake -v",
            "ninja -n",
            "ninja -t targets",
            "ninja -C build clean",
            "mvn clean",
            "mvn help",
            "mvn --version",
            "gradle clean",
            "gradle tasks",
            "./gradlew clean help dependencies",
            "./gradlew --dry-run test",
            "./gradlew -m build",
            // Transparent prefixes with unknown options or non-heavy inner cmds (10)
            "env -S 'cargo test'",
            "time -f '%E' cargo test",
            "timeout --unknown 60 cargo test",
            "nice --help",
            "npx --unknown-opt jest",
            "uv run --unknown-flag pytest",
            "env FOO=1 echo cargo test",
            "timeout 10 sleep 1",
            "poetry run python manage.py runserver",
            "nohup ./server &",
            // Heredocs, comments, command substitutions, unbalanced quotes, wrapped runs (14)
            "cat <<'EOF'\ncargo test\nnpm test\nEOF",
            "cat <<-EOF\n\tpytest\n\tEOF",
            "echo $(cargo test)",
            "echo `npm test`",
            "x=$(cargo build)",
            "echo foo # cargo test",
            "echo 'unbalanced quote cargo test",
            "echo \"unbalanced double quote pytest",
            "runleash run -- cargo test",
            "runleash run --shell -- 'cargo test && npm test'",
            "/opt/homebrew/bin/runleash run -- pytest",
            "runleash check",
            "runleash status",
            "runleash prune --explain",
        ];

        let total = heavy_corpus.len() + light_corpus.len();
        assert!(
            total >= 200,
            "corpus must contain at least 200 commands, got {total}"
        );

        let mut false_positives = Vec::new();
        for &cmd in light_corpus {
            if classify_command(cmd, &cfg) != Classification::Light {
                false_positives.push(cmd);
            }
        }
        assert!(
            false_positives.is_empty(),
            "light commands wrongly denied ({}): {false_positives:?}",
            false_positives.len()
        );

        let mut missed_heavy = Vec::new();
        for &cmd in heavy_corpus {
            if classify_command(cmd, &cfg) != Classification::Heavy {
                missed_heavy.push(cmd);
            }
        }
        let detected = heavy_corpus.len() - missed_heavy.len();
        let recall_pct = (detected * 100) / heavy_corpus.len();
        assert!(
            recall_pct >= 95,
            "heavy recall {recall_pct}% ({detected}/{}) below 95%; missed: {missed_heavy:?}",
            heavy_corpus.len()
        );
    }

    #[test]
    fn strip_transparent_prefixes_handles_many_prefixes_linearly() {
        let cfg = default_hook_config();
        let many_envs = format!("{}cargo test", "env ".repeat(50_000));
        assert_eq!(classify_command(&many_envs, &cfg), Classification::Heavy);

        let attached_py = "env python3 -mpytest -q";
        assert_eq!(classify_command(attached_py, &cfg), Classification::Heavy);
    }

    #[test]
    fn turbo_run_consumes_space_separated_flag_values() {
        let cfg = default_hook_config();

        for light_cmd in [
            "turbo run --filter app dev",
            "turbo run -F app dev",
            "turbo run --cwd ./web --concurrency 2 --output-logs full --env-mode strict dev",
            "turbo --cwd ./web run --filter app dev",
            "turbo run --filter",
        ] {
            assert_eq!(
                classify_command(light_cmd, &cfg),
                Classification::Light,
                "expected Light for: {light_cmd}"
            );
        }

        for heavy_cmd in [
            "turbo run --filter app build",
            "turbo run -F app test",
            "turbo --cwd ./web run --filter app build",
        ] {
            assert_eq!(
                classify_command(heavy_cmd, &cfg),
                Classification::Heavy,
                "expected Heavy for: {heavy_cmd}"
            );
        }
    }
}
