//! Embedded jq-style response filtering (`jaq` dialect) for read/list storage MCP tools.
//!
//! Filters are applied to the policy-filtered JSON response of a tool; the server's response size
//! limit is enforced on the filtered output. Because filtering runs strictly AFTER access policy
//! and deny-pattern enforcement, hidden entries never reach the filter.
//!
//! Hardening against hostile or pathological filters:
//!
//! - Filter length is capped at [`MAX_FILTER_LEN`]; syntax and symbol resolution are checked
//!   BEFORE contacting any storage provider ([`JqFilter::parse`]).
//! - Native `env` is removed (no process environment leakage), `debug`/`stderr` are replaced by
//!   silent no-ops (server stderr is for logs only), `$ENV` and `input`/`inputs` are undefined,
//!   module loading from disk is disabled, and `halt` / `halt_error` are turned into safe errors
//!   without leaking exit codes.
//! - Runtime errors never include input values (preventing exfiltration via `error(.)`).
//! - Output size is bounded incrementally during evaluation; evaluation stops as soon as the
//!   limit is exceeded.
//! - Execution is time-bounded ([`JqRunner`]). In production `serve` mode, filters can be run in
//!   an isolated subprocess with a cleared environment ([`JqRunner::subprocess`] + [`run_worker`])
//!   so unbounded recursion or infinite loops only terminate the worker process.
//!
//! Multiple filter outputs are returned as a JSON array, zero outputs as `[]`, and a single output
//! as-is.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use jaq_core::load::{self, Arena, File, Loader};
use jaq_core::native::{Fun, v};
use jaq_core::{Compiler, Ctx, Native, Vars, compile, data};
use jaq_json::Val;
use rmcp::model::JsonObject;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::ToolError;

/// Tool argument name for jq filtering.
pub const JQ_ARG: &str = "jq";

/// Maximum filter length in bytes.
pub const MAX_FILTER_LEN: usize = 4096;

/// Default filter execution timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Stack size for filter parsing and evaluation threads (256 MiB virtual, committed on demand).
/// `jaq` parsing and evaluation are recursive and can exceed tokio's default 2 MiB worker stack.
const STACK_SIZE: usize = 256 * 1024 * 1024;

/// Maximum length of a compile/parse error message.
const MAX_ERROR_LEN: usize = 1000;

/// Native `jaq` functions excluded from filters:
/// - `env` would expose the server's process environment.
/// - `debug_empty` and `stderr_empty` (backing `debug` and `stderr`) are replaced with silent
///   implementations so filter output never pollutes server stderr logs.
const EXCLUDED_FUNS: &[&str] = &["env", "debug_empty", "stderr_empty"];

/// Description of the `jq` property in tool schemas.
const ARG_DESCRIPTION: &str = "Optional jq filter (jaq dialect) for the JSON result, e.g. \
    `[.entries[] | {name, size}]` (see server instructions).";

/// JSON Schema property definition for the optional `jq` argument.
pub fn jq_property() -> Value {
    json!({"type": "string", "description": ARG_DESCRIPTION})
}

/// Validated jq filter (syntax, symbols, and length checked without executing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JqFilter(String);

impl JqFilter {
    /// Parse and compile `code` without executing it.
    pub fn parse(code: &str) -> Result<Self, ToolError> {
        let code = code.trim();
        if code.is_empty() {
            return Err(ToolError::new("argument `jq`: the filter is empty"));
        }
        if code.len() > MAX_FILTER_LEN {
            return Err(ToolError::new(format!(
                "argument `jq`: the filter is longer than {MAX_FILTER_LEN} bytes"
            )));
        }
        let owned = code.to_owned();
        on_big_stack(move || compile_filter(&owned).map(|_| ()))
            .and_then(|result| result)
            .map_err(|err| ToolError::new(format!("argument `jq`: {err}")))?;
        Ok(Self(code.to_owned()))
    }

    /// Raw validated filter source.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Extract and validate the optional `jq` argument from a JSON object (`null` means omitted).
pub fn take_jq(args: &mut JsonObject) -> Result<Option<JqFilter>, ToolError> {
    match args.remove(JQ_ARG) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(code)) => JqFilter::parse(&code).map(Some),
        Some(_) => Err(ToolError::new(
            "argument `jq` must be a string with a jq filter",
        )),
    }
}

/// Output of running a [`JqFilter`]: compact JSON, possibly truncated to the size limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterOutput {
    pub text: String,
    /// `true` if the output exceeded the size limit and was truncated (`text` may not be valid JSON).
    pub truncated: bool,
}

/// Strategy for executing [`JqFilter`] expressions.
#[derive(Debug, Clone)]
pub struct JqRunner {
    worker: Option<WorkerCommand>,
    timeout: Duration,
}

#[derive(Debug, Clone)]
struct WorkerCommand {
    program: PathBuf,
    args: Vec<String>,
}

impl Default for JqRunner {
    fn default() -> Self {
        Self::in_process()
    }
}

impl JqRunner {
    /// Execute filters in a dedicated thread of the current process (suitable for tests and
    /// embedding). Production stdio servers should prefer [`Self::subprocess`].
    pub fn in_process() -> Self {
        Self {
            worker: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Execute each filter in an isolated child process (`program args...`) running [`run_worker`]
    /// with a cleared environment and enforced timeout.
    pub fn subprocess(
        program: impl Into<PathBuf>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            worker: Some(WorkerCommand {
                program: program.into(),
                args: args.into_iter().map(Into::into).collect(),
            }),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Override the filter execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Run `filter` over `input`, capping output at `max_output_bytes`.
    pub async fn run(
        &self,
        filter: &JqFilter,
        input: Value,
        max_output_bytes: usize,
    ) -> Result<FilterOutput, String> {
        let request = WorkerRequest {
            filter: filter.as_str().to_owned(),
            input,
            max_output_bytes,
        };
        match &self.worker {
            Some(command) => run_subprocess(command, &request, self.timeout).await,
            None => run_in_thread(request, self.timeout).await,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct WorkerRequest {
    filter: String,
    input: Value,
    max_output_bytes: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkerResponse {
    Output(FilterOutput),
    Error(String),
}

/// Subprocess worker entry point: reads one [`WorkerRequest`] JSON from `input` and writes one
/// [`WorkerResponse`] JSON to `output`.
pub fn run_worker(mut input: impl Read, mut output: impl Write) -> std::io::Result<()> {
    let mut buf = Vec::new();
    input.read_to_end(&mut buf)?;
    let response = match serde_json::from_slice::<WorkerRequest>(&buf) {
        Ok(request) => evaluate_on_big_stack(request),
        Err(err) => Err(format!("invalid filter request: {err}")),
    };
    let response = match response {
        Ok(out) => WorkerResponse::Output(out),
        Err(err) => WorkerResponse::Error(err),
    };
    serde_json::to_writer(&mut output, &response).map_err(std::io::Error::other)?;
    output.flush()
}

async fn run_in_thread(request: WorkerRequest, timeout: Duration) -> Result<FilterOutput, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("jq-filter".into())
        .stack_size(STACK_SIZE)
        .spawn(move || {
            let _ = tx.send(evaluate(request));
        })
        .map_err(|err| format!("cannot start the filter: {err}"))?;
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("the filter crashed".into()),
        Err(_) => Err(timeout_message(timeout)),
    }
}

async fn run_subprocess(
    command: &WorkerCommand,
    request: &WorkerRequest,
    timeout: Duration,
) -> Result<FilterOutput, String> {
    let payload =
        serde_json::to_vec(request).map_err(|err| format!("cannot encode the input: {err}"))?;
    let mut cmd = tokio::process::Command::new(&command.program);
    cmd.args(&command.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("cannot start the filter process: {err}"))?;

    // Worker output is a JSON-encoded string; escaping can expand up to 6x. Cap reads strictly.
    let cap = request
        .max_output_bytes
        .saturating_mul(6)
        .saturating_add(64 * 1024);
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let exchange = async {
        let write = async {
            if let Some(mut stdin) = stdin {
                let _ = stdin.write_all(&payload).await;
                let _ = stdin.shutdown().await;
            }
        };
        let read = async {
            let mut out = Vec::new();
            if let Some(stdout) = stdout {
                let _ = stdout.take(cap as u64).read_to_end(&mut out).await;
            }
            out
        };
        let ((), out) = tokio::join!(write, read);
        let status = child.wait().await;
        (out, status)
    };
    let (out, status) = match tokio::time::timeout(timeout, exchange).await {
        Ok(result) => result,
        Err(_) => {
            let _ = child.start_kill();
            return Err(timeout_message(timeout));
        }
    };
    match serde_json::from_slice::<WorkerResponse>(&out) {
        Ok(WorkerResponse::Output(output)) => Ok(output),
        Ok(WorkerResponse::Error(err)) => Err(err),
        Err(_) => {
            let status = status.map_err(|err| format!("the filter process failed: {err}"))?;
            tracing::debug!(%status, "jq worker process exited without a valid response");
            Err(
                "the filter process crashed (for example, because of unbounded recursion); \
                 simplify the filter"
                    .into(),
            )
        }
    }
}

fn timeout_message(timeout: Duration) -> String {
    format!(
        "the filter did not finish within {} s; simplify it",
        timeout.as_secs_f64()
    )
}

fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    std::thread::Builder::new()
        .name("jq-filter".into())
        .stack_size(STACK_SIZE)
        .spawn(f)
        .map_err(|err| format!("cannot start the filter: {err}"))?
        .join()
        .map_err(|_| "the filter crashed".to_owned())
}

fn evaluate_on_big_stack(request: WorkerRequest) -> Result<FilterOutput, String> {
    on_big_stack(move || evaluate(request)).and_then(|result| result)
}

type Data = data::JustLut<Val>;

fn funs() -> impl Iterator<Item = Fun<Data>> {
    let silent: [Fun<Data>; 2] = [
        ("debug_empty", v(0), silent()),
        ("stderr_empty", v(0), silent()),
    ];
    jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs())
        .filter(|(name, _, _)| !EXCLUDED_FUNS.contains(name))
        .chain(silent)
}

fn silent() -> Native<Data> {
    Native::new(|_| Box::new(std::iter::empty()))
}

fn compile_filter(code: &str) -> Result<jaq_core::Filter<Data>, String> {
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    // Loader without search paths: `import`/`include` cannot read files from disk.
    let loader = Loader::new(defs);
    let arena = Arena::default();
    let modules = loader
        .load(&arena, File { code, path: () })
        .map_err(|errs| describe_load_errors(&errs))?;
    Compiler::default()
        .with_funs(funs())
        .compile(modules)
        .map_err(|errs| describe_compile_errors(&errs))
}

fn evaluate(request: WorkerRequest) -> Result<FilterOutput, String> {
    let filter = compile_filter(&request.filter)?;
    let input: Val = serde_json::from_value(request.input)
        .map_err(|err| format!("cannot convert the response: {err}"))?;
    let ctx = Ctx::<Data>::new(&filter.lut, Vars::new([]));
    let mut writer = OutputWriter::new(request.max_output_bytes);
    for item in filter.id.run((ctx, input)) {
        match item {
            Ok(value) => {
                if !writer.push(&value) {
                    break;
                }
            }
            // Do not call `unwrap_valr`: `halt` would terminate the process.
            Err(exn) => {
                return Err(match exn.get_err() {
                    Ok(err) => runtime_error_kind(&err.to_string()).to_owned(),
                    Err(exn) => match exn.get_halt() {
                        // Never expose the exit code: a filter could compute it from input data.
                        Ok(_) => "`halt` is not supported".to_owned(),
                        Err(_) => "internal filter error".to_owned(),
                    },
                });
            }
        }
    }
    Ok(writer.finish())
}

/// Value-free runtime error descriptions so filter errors cannot exfiltrate input values.
fn runtime_error_kind(message: &str) -> &'static str {
    if message.starts_with("cannot index ") {
        "runtime error: cannot index a value (wrong type or missing field); values are not \
         shown in filter errors"
    } else if message.starts_with("cannot use ") {
        "runtime error: a value has the wrong type for this operation; values are not shown in \
         filter errors"
    } else if message.starts_with("cannot calculate ") {
        "runtime error: arithmetic on incompatible values; values are not shown in filter errors"
    } else if message.starts_with("invalid path expression") {
        "runtime error: invalid path expression; values are not shown in filter errors"
    } else {
        "runtime error: the filter raised an error (for example with `error`); its value is not \
         shown"
    }
}

struct OutputWriter {
    max: usize,
    buf: Vec<u8>,
    count: usize,
    truncated: bool,
}

impl OutputWriter {
    fn new(max: usize) -> Self {
        Self {
            max,
            buf: Vec::new(),
            count: 0,
            truncated: false,
        }
    }

    fn push(&mut self, value: &Val) -> bool {
        if self.count > 0 {
            self.buf.push(b',');
        }
        self.buf.extend_from_slice(value.to_string().as_bytes());
        self.count += 1;
        if self.buf.len() + 2 > self.max {
            self.truncated = true;
            return false;
        }
        true
    }

    fn finish(self) -> FilterOutput {
        let mut text = if self.count == 1 && !self.truncated {
            String::from_utf8_lossy(&self.buf).into_owned()
        } else {
            let mut text = String::with_capacity(self.buf.len() + 2);
            text.push('[');
            text.push_str(&String::from_utf8_lossy(&self.buf));
            if !self.truncated {
                text.push(']');
            }
            text
        };
        let truncated = truncate_text(&mut text, self.max) || self.truncated;
        FilterOutput { text, truncated }
    }
}

/// Truncate `text` to at most `max` bytes on a UTF-8 char boundary. Returns `true` if truncated.
pub fn truncate_text(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

fn shorten(mut text: String) -> String {
    if truncate_text(&mut text, MAX_ERROR_LEN) {
        text.push('…');
    }
    text
}

fn near(rest: &str) -> String {
    let rest = rest.trim();
    if rest.is_empty() {
        return "at the end of the filter".to_owned();
    }
    let snippet: String = rest.chars().take(30).collect();
    format!("near `{snippet}`")
}

fn describe_load_errors(errs: &load::Errors<&str, ()>) -> String {
    let mut messages = Vec::new();
    for (_, err) in errs {
        match err {
            load::Error::Io(items) => {
                for (path, _) in items {
                    messages.push(format!(
                        "cannot load module `{path}`: modules are not supported"
                    ));
                }
            }
            load::Error::Lex(items) => {
                for (expect, rest) in items {
                    let what = match expect {
                        load::lex::Expect::Digit => "a digit",
                        load::lex::Expect::Ident => "an identifier",
                        load::lex::Expect::Delim("(") => "a closing parenthesis",
                        load::lex::Expect::Delim("[") => "a closing bracket",
                        load::lex::Expect::Delim("{") => "a closing brace",
                        load::lex::Expect::Delim("\"") => "a closing quote",
                        load::lex::Expect::Delim(_) => "a closing delimiter",
                        load::lex::Expect::Escape => "a string escape sequence",
                        load::lex::Expect::Unicode => "a 4-digit hexadecimal code point",
                        load::lex::Expect::Token => "a valid token",
                        _ => "a valid token",
                    };
                    messages.push(format!("syntax error: expected {what} {}", near(rest)));
                }
            }
            load::Error::Parse(items) => {
                for (expect, rest) in items {
                    messages.push(format!(
                        "syntax error: expected {} {}",
                        expect.as_str(),
                        near(rest)
                    ));
                }
            }
        }
    }
    if messages.is_empty() {
        messages.push("invalid filter".to_owned());
    }
    shorten(messages.join("; "))
}

fn describe_compile_errors(errs: &compile::Errors<&str, ()>) -> String {
    let mut messages = Vec::new();
    for (_, items) in errs {
        for (name, undefined) in items {
            let detail = match undefined {
                compile::Undefined::Filter(arity) => format!("filter `{name}/{arity}`"),
                other => format!("{} `{name}`", other.as_str()),
            };
            messages.push(format!("undefined {detail}"));
        }
    }
    if messages.is_empty() {
        messages.push("invalid filter".to_owned());
    }
    shorten(messages.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(code: &str) -> JqFilter {
        JqFilter::parse(code).unwrap()
    }

    async fn run(code: &str, input: Value, max: usize) -> Result<FilterOutput, String> {
        JqRunner::in_process().run(&filter(code), input, max).await
    }

    fn parse_err(code: &str) -> String {
        JqFilter::parse(code).unwrap_err().message().to_owned()
    }

    #[tokio::test]
    async fn selects_fields() {
        let input = json!([
            {"name": "a.txt", "size": 10, "extra": "long"},
            {"name": "b.txt", "size": 20, "extra": "long"},
        ]);
        let out = run(".[] | {name, size}", input.clone(), 1024)
            .await
            .unwrap();
        assert_eq!(
            out,
            FilterOutput {
                text: r#"[{"name":"a.txt","size":10},{"name":"b.txt","size":20}]"#.into(),
                truncated: false
            }
        );
        let one = run(".[0].name", input.clone(), 1024).await.unwrap();
        assert_eq!(one.text, r#""a.txt""#);
        let none = run(".[] | select(.name == \"c.txt\")", input, 1024)
            .await
            .unwrap();
        assert_eq!(none.text, "[]");
    }

    #[tokio::test]
    async fn limits_output_size() {
        let out = run("range(100000)", json!(null), 64).await.unwrap();
        assert!(out.truncated);
        assert!(out.text.len() <= 64, "{}", out.text);
        assert!(out.text.starts_with("[0,1,2"));

        let out = run(".", json!({"s": "ж".repeat(100)}), 51).await.unwrap();
        assert!(out.truncated);
        assert!(out.text.len() <= 51);

        let out = run("repeat(1)", json!(null), 32).await.unwrap();
        assert!(out.truncated);
    }

    #[test]
    fn rejects_bad_filters_before_running() {
        assert!(parse_err(".a |").contains("syntax error"));
        assert!(parse_err("{a:").contains("syntax error"));
        assert!(parse_err("nosuchfn").contains("undefined filter `nosuchfn/0`"));
        assert!(parse_err("").contains("empty"));
        assert!(parse_err(&".a".repeat(MAX_FILTER_LEN)).contains("longer than"));
        assert!(parse_err("env").contains("undefined filter `env/0`"));
        assert!(parse_err("$ENV").contains("undefined variable `$ENV`"));
        assert!(parse_err("input").contains("undefined filter `input/0`"));
        assert!(parse_err("inputs").contains("undefined filter `inputs/0`"));
        assert!(parse_err("include \"x\"; .").contains("module"));
        assert!(parse_err("import \"x\" as x; .").contains("module"));

        let deep = format!("{}.{}", "[".repeat(2000), "]".repeat(2000));
        assert!(JqFilter::parse(&deep).is_ok());
    }

    #[tokio::test]
    async fn runtime_errors_never_leak_values() {
        let err = run(".a[] | {x}", json!({"a": [1]}), 1024)
            .await
            .unwrap_err();
        assert!(err.contains("runtime error: cannot index"), "{err}");
        assert!(!err.contains('1'), "{err}");

        let err = run("error(\"boom\")", json!(null), 1024).await.unwrap_err();
        assert!(!err.contains("boom"), "{err}");
        assert!(err.contains("raised an error"), "{err}");

        let err = run("error(.)", json!("SECRET-TEXT"), 1024)
            .await
            .unwrap_err();
        assert!(!err.contains("SECRET"), "{err}");

        let err = run(".a + 1", json!({"a": "SECRET"}), 1024)
            .await
            .unwrap_err();
        assert!(!err.contains("SECRET"), "{err}");

        let err = run("halt_error(42)", json!("x"), 1024).await.unwrap_err();
        assert!(!err.contains("42"), "{err}");
        let err = run("halt", json!(null), 1024).await.unwrap_err();
        assert!(err.contains("`halt` is not supported"), "{err}");
    }

    #[tokio::test]
    async fn debug_is_silent() {
        let out = run("debug | stderr | .a", json!({"a": 1}), 1024)
            .await
            .unwrap();
        assert_eq!(out.text, "1");
    }

    #[tokio::test]
    async fn in_process_timeout() {
        let runner = JqRunner::in_process().with_timeout(Duration::from_millis(100));
        let err = runner
            .run(&filter("last(range(1e15))"), json!(null), 1024)
            .await
            .unwrap_err();
        assert!(err.contains("did not finish"), "{err}");
    }

    #[test]
    fn worker_protocol_roundtrip() {
        let request = json!({"filter": ".a", "input": {"a": [1, 2]}, "max_output_bytes": 100});
        let mut out = Vec::new();
        run_worker(request.to_string().as_bytes(), &mut out).unwrap();
        let response: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            response,
            json!({"output": {"text": "[1,2]", "truncated": false}})
        );

        let mut out = Vec::new();
        run_worker(&b"not json"[..], &mut out).unwrap();
        let response: Value = serde_json::from_slice(&out).unwrap();
        assert!(response["error"].as_str().unwrap().contains("invalid"));
    }

    #[test]
    fn takes_argument() {
        let mut args = JsonObject::new();
        args.insert("jq".into(), json!(".a"));
        args.insert("path".into(), json!("/Work"));
        assert_eq!(take_jq(&mut args).unwrap().unwrap().as_str(), ".a");
        assert!(!args.contains_key("jq"));
        args.insert("jq".into(), Value::Null);
        assert!(take_jq(&mut args).unwrap().is_none());
        args.insert("jq".into(), json!(1));
        assert!(take_jq(&mut args).is_err());
    }
}
