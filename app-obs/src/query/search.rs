//! Bounded Boolean search over catalogued logs. User text never becomes SQL
//! or a raw regular expression.
use super::*;
use crate::namespaces::Target;
use futures_util::StreamExt;
use regex::{Regex, RegexBuilder};
use std::cell::OnceCell;

pub(crate) const LIMIT: usize = 100;

#[derive(Serialize, serde::Deserialize)]
pub(crate) struct Hit {
    pub deployment: String,
    #[serde(flatten)]
    pub row: LogRow,
}

pub(crate) enum Search {
    Any(Vec<Search>),
    All(Vec<Search>),
    Not(Box<Search>),
    Term(String, Option<Regex>),
}

type Parsed<T> = Result<T, &'static str>;

impl Search {
    pub fn parse(input: &str) -> Parsed<Self> {
        if input.len() > 2048 {
            return Err("Search is limited to 2048 bytes");
        }
        static TOKEN: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
            Regex::new(r#""(?:\\.|[^"\\])*"|[():]|(?:\\.|[^\s():"\\])+"#).unwrap()
        });
        let mut tokens = Vec::new();
        let mut end = 0;
        for m in TOKEN.find_iter(input) {
            if !input[end..m.start()].trim().is_empty() {
                return Err("Unclosed quote or incomplete escape");
            }
            tokens.push(m.as_str());
            end = m.end();
        }
        if !input[end..].trim().is_empty() {
            return Err("Unclosed quote or incomplete escape");
        }
        let mut parser = Parser { tokens: &tokens, terms: 0 };
        let result = parser.expression("", 0)?;
        if !parser.tokens.is_empty() {
            return Err("Unexpected closing parenthesis");
        }
        Ok(result)
    }

    pub(super) fn matches_row(&self, batch: &RecordBatch, index: usize, target: &Target) -> bool {
        self.matches(&Line { batch, index, target, fields: OnceCell::new() })
    }

    fn matches(&self, line: &Line<'_>) -> bool {
        match self {
            Self::Any(xs) => xs.iter().any(|x| x.matches(line)),
            Self::All(xs) => xs.iter().all(|x| x.matches(line)),
            Self::Not(x) => !x.matches(line),
            Self::Term(field, re) => {
                let test = |s: &str| re.as_ref().is_none_or(|r| r.is_match(s));
                if field.is_empty() {
                    return re.is_none() || ["message", "fields", "source", "backend", "host",
                        "service", "environment", "region", "deployment", "namespace", "level",
                        "trace_id", "span_id", "request_id"].iter().any(|key| line.test(key, test));
                }
                line.test(field, test)
            }
        }
    }
}

struct Parser<'a> {
    tokens: &'a [&'a str],
    terms: usize,
}

impl<'a> Parser<'a> {
    fn eat(&mut self, token: &str) -> bool {
        if self.tokens.first() != Some(&token) {
            return false;
        }
        self.tokens = &self.tokens[1..];
        true
    }

    fn word(&mut self) -> Parsed<&'a str> {
        match self.tokens.split_first() {
            None | Some((&("(" | ")" | ":" | "AND" | "OR" | "NOT"), _)) => Err("Expected a search term"),
            Some((&word, rest)) => {
                self.tokens = rest;
                Ok(word)
            }
        }
    }

    // Adjacent clauses imply OR. AND binds tighter, then unary NOT.
    fn expression(&mut self, field: &str, depth: usize) -> Parsed<Search> {
        let mut alternatives = Vec::new();
        loop {
            let mut required = vec![self.atom(field, depth)?];
            while self.eat("AND") {
                required.push(self.atom(field, depth)?);
            }
            alternatives.push(Search::All(required));
            if self.tokens.is_empty() || self.tokens[0] == ")" {
                break;
            }
            self.eat("OR");
        }
        Ok(Search::Any(alternatives))
    }

    fn atom(&mut self, inherited: &str, depth: usize) -> Parsed<Search> {
        if depth > 12 {
            return Err("Search nesting exceeds 12 levels");
        }
        if self.eat("NOT") {
            return Ok(Search::Not(Box::new(self.atom(inherited, depth + 1)?)));
        }
        let field = if self.tokens.get(1) == Some(&":") {
            let key = self.word()?;
            self.eat(":");
            key
        } else {
            inherited
        };
        if self.eat("(") {
            let group = self.expression(field, depth + 1)?;
            if !self.eat(")") {
                return Err("Expected closing parenthesis");
            }
            return Ok(group);
        }
        self.terms += 1;
        if self.terms > 32 {
            return Err("Search is limited to 32 terms");
        }
        let value = self.word()?;
        let exists = matches!(field, "_exists_" | "_missing_");
        let key = match if exists { value } else { field } {
            "runtime_env" | "deployment.environment.name" => "environment",
            "service.name" => "service",
            "" | "service" | "environment" | "region" | "namespace" | "deployment" | "level"
            | "backend" | "source" | "host" | "trace_id" | "span_id" | "request_id" | "message" =>
                if exists { value } else { field },
            k if k.starts_with("fields.") && k.len() > 7 => k,
            _ => return Err("Unknown log field. Use fields.name for a structured attribute"),
        };
        if exists || value == "*" {
            let term = Search::Term(key.into(), None);
            return Ok(if field == "_missing_" { Search::Not(Box::new(term)) } else { term });
        }
        let quoted = value.starts_with('"');
        let text = if quoted { &value[1..value.len()-1] } else { value };
        if text.is_empty() {
            return Err("Empty search term");
        }
        let mut pattern = String::new();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            match c {
                '*' if !quoted => pattern.push_str(".*"),
                '?' if !quoted => pattern.push('.'),
                '\\' => pattern.push_str(&regex::escape(&chars.next().ok_or("Incomplete escape")?.to_string())),
                _ => pattern.push_str(&regex::escape(&c.to_string())),
            }
        }
        if !matches!(key, "" | "message") {
            pattern = format!(r"\A{pattern}\z");
        }
        let re = RegexBuilder::new(&pattern).case_insensitive(true).dot_matches_new_line(true)
            .size_limit(256 * 1024).build().map_err(|_| "Search pattern too complex")?;
        Ok(Search::Term(key.into(), Some(re)))
    }
}

struct Line<'a> {
    batch: &'a RecordBatch,
    index: usize,
    target: &'a Target,
    fields: OnceCell<serde_json::Value>,
}

impl Line<'_> {
    fn test(&self, key: &str, test: impl Fn(&str) -> bool) -> bool {
        let t = self.target;
        let column = |key| string_at(self.batch, key, self.index);
        match key {
            "namespace" => test(&t.namespace),
            "deployment" => test(&t.deployment),
            "service" => test(&t.service),
            "environment" => test(&t.environment),
            "region" => test(&t.region),
            _ if key.starts_with("fields.") => {
                let json = self.fields.get_or_init(|| column("fields").and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default());
                let path = &key[7..];
                let v = json.get(path).or_else(|| path.split('.').try_fold(json, |v, k| v.get(k)));
                match v {
                    Some(serde_json::Value::String(s)) => test(s),
                    Some(v) if v.is_boolean() || v.is_number() => test(&v.to_string()),
                    _ => false,
                }
            }
            _ => column(key).is_some_and(test),
        }
    }
}

impl Engine {
    pub(crate) async fn search(&self, window: Window, ns: Option<&str>, targets: &[&Target], instance: Option<&str>, search: &Search)
        -> Result<(u64, Vec<Hit>), QueryError>
    {
        if targets.is_empty() {
            return Ok((0, vec![]));
        }
        let _permit = self.permit()?;
        self.deadline(async {
            let ids = targets.iter().map(|t| lit(t.deployment.clone())).collect();
            let mut df = self.ctx.table(Table::Logs.name()).await?
                .filter(scan_filter(window, None, true).and(col("deployment").in_list(ids, false)))?;
            if let Some(ns) = ns {
                df = df.filter(namespace_filter(ns))?;
            }
            if let Some(id) = instance {
                df = df.filter(col("backend").eq(lit(id.to_owned())))?;
            }
            let mut stream = df.with_column("level", effective_level())?.execute_stream().await?;
            let mut best = BTreeMap::new();
            let mut total = 0u64;
            while let Some(batch) = stream.next().await {
                let batch = batch?;
                for index in 0..batch.num_rows() {
                    if index % 256 == 0 {
                        tokio::task::yield_now().await;
                    }
                    let get = |name| string_at(&batch, name, index);
                    let ns = get("namespace").unwrap_or(LEGACY_NAMESPACE);
                    let Some(id) = get("deployment") else { continue };
                    // The catalog is sorted by namespace and deployment. Check
                    // both even for operator queries and pre-attribution files.
                    let Ok(i) = targets.binary_search_by(|t| (t.namespace.as_str(), t.deployment.as_str()).cmp(&(ns, id))) else { continue };
                    let target = targets[i];
                    if get("service").is_some_and(|v| v != target.service)
                        || get("environment").is_some_and(|v| v != target.environment)
                        || get("region").is_some_and(|v| v != target.region) {
                        continue;
                    }
                    let Some(ts) = millis_at(&batch, "ts", index) else { continue };
                    if !search.matches_row(&batch, index, target) { continue; }
                    total += 1;
                    if best.len() == LIMIT {
                        if best.first_key_value().is_some_and(|(&(oldest, _), _)| oldest >= ts) { continue; }
                        best.pop_first();
                    }
                    let mut row = log_row(&batch, index, ts);
                    row.namespace = Some(ns.into());
                    row.service = Some(target.service.clone());
                    row.environment = Some(target.environment.clone());
                    row.region = Some(target.region.clone());
                    best.insert((ts, total), Hit { deployment: id.into(), row });
                }
            }
            Ok((total, best.into_values().rev().collect()))
        }).await
    }
}
