use std::collections::HashMap;
use std::sync::Mutex;

use crate::store::parse_headers;
use chrono::{DateTime, Duration, Utc};
use regex::RegexBuilder;

use crate::sieve::ast::{
    AddressPart, Command, MatchType, Script, SetModifier, SizeComparator, Test, VacationParams,
};

/// Message context evaluated against a Sieve Script.
#[derive(Debug, Clone)]
pub struct SieveMessage {
    pub headers: Vec<(String, String)>,
    pub size: u64,
    pub envelope_from: Option<String>,
    pub envelope_to: Option<String>,
    pub environment: HashMap<String, String>,
}

impl SieveMessage {
    /// Builds a `SieveMessage` from raw RFC 5322 bytes.
    pub fn from_raw(raw: &[u8]) -> Self {
        let parsed = parse_headers(raw);
        Self {
            headers: parsed.all,
            size: raw.len() as u64,
            envelope_from: None,
            envelope_to: None,
            environment: HashMap::new(),
        }
    }

    /// Attaches SMTP/LMTP envelope sender and recipient (for RFC 5228 envelope & RFC 5233 subaddress).
    #[must_use]
    pub fn with_envelope(mut self, from: impl Into<String>, to: impl Into<String>) -> Self {
        self.envelope_from = Some(from.into());
        self.envelope_to = Some(to.into());
        self
    }

    /// Attaches RFC 5183 / RFC 6785 environment key/value pairs (e.g. imap.mailbox, imap.cause).
    #[must_use]
    pub fn with_environment(mut self, env: HashMap<String, String>) -> Self {
        self.environment = env;
        self
    }

    /// First value of header `name` (case-insensitive), if present.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_values(name).into_iter().next()
    }

    fn header_values(&self, name: &str) -> Vec<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| k == &lower)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Returns the first From address extracted from headers, if present.
    pub fn sender_address(&self) -> Option<String> {
        self.header_values("from")
            .into_iter()
            .flat_map(extract_emails_from_header)
            .next()
    }
}

/// Resulting action produced by evaluating a Sieve script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SieveAction {
    Keep,
    Discard,
    FileInto(String),
    Redirect(String),
    Reject(String),
    AddFlags(Vec<String>),
    SetFlags(Vec<String>),
    RemoveFlags(Vec<String>),
    Vacation(VacationParams),
}

/// Thread-safe RFC 5230 vacation auto-responder deduplication tracker.
#[derive(Debug, Default)]
pub struct VacationTracker {
    sent: Mutex<HashMap<(String, String, String), DateTime<Utc>>>,
}

impl VacationTracker {
    /// Creates an empty vacation tracker.
    pub fn new() -> Self {
        Self::default()
    }

    fn key(
        account: &str,
        sender: &str,
        params: &VacationParams,
    ) -> Option<(String, String, String)> {
        let sender_norm = sender.trim().to_ascii_lowercase();
        if sender_norm.is_empty()
            || sender_norm.starts_with("mailer-daemon@")
            || sender_norm.starts_with("postmaster@")
        {
            return None;
        }
        let handle = params
            .handle
            .clone()
            .or_else(|| params.subject.clone())
            .unwrap_or_else(|| params.reason.clone());
        Some((account.to_ascii_lowercase(), sender_norm, handle))
    }

    /// True if a reply is due (no reply to this sender within the
    /// `:days` window). Does not record anything: call
    /// [`Self::record_response`] only after the reply was actually
    /// sent, so a failed send does not suppress replies for days.
    pub fn would_respond(&self, account: &str, sender: &str, params: &VacationParams) -> bool {
        let Some(key) = Self::key(account, sender, params) else {
            return false;
        };
        let window = Duration::days(i64::from(params.days.unwrap_or(7).max(1)));
        let Ok(guard) = self.sent.lock() else {
            return false;
        };
        match guard.get(&key) {
            Some(&last_sent) => Utc::now().signed_duration_since(last_sent) >= window,
            None => true,
        }
    }

    /// Record that a vacation reply was sent to `sender` just now.
    pub fn record_response(&self, account: &str, sender: &str, params: &VacationParams) {
        if let Some(key) = Self::key(account, sender, params) {
            if let Ok(mut guard) = self.sent.lock() {
                guard.insert(key, Utc::now());
            }
        }
    }

    /// Returns true if a vacation auto-reply should be sent and records the send timestamp.
    pub fn should_respond(&self, account: &str, sender: &str, params: &VacationParams) -> bool {
        if self.would_respond(account, sender, params) {
            self.record_response(account, sender, params);
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
struct EvalState {
    vars: HashMap<String, String>,
    match_vars: Vec<String>,
}

impl EvalState {
    /// Expands RFC 5229 variable references in a string (named vars and 0..9 match vars).
    fn expand(&self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_end) = input[i + 2..].find('}') {
                    let var_name = &input[i + 2..i + 2 + rel_end];
                    if let Ok(idx) = var_name.parse::<usize>() {
                        if let Some(val) = self.match_vars.get(idx) {
                            out.push_str(val);
                        }
                    } else if let Some(val) = self.vars.get(&var_name.to_ascii_lowercase()) {
                        out.push_str(val);
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
            if let Some(ch) = input[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    fn set_var(&mut self, modifiers: &[SetModifier], name: &str, raw_value: &str) {
        let mut val = self.expand(raw_value);
        for m in modifiers.iter().rev() {
            val = match m {
                SetModifier::Lower => val.to_lowercase(),
                SetModifier::Upper => val.to_uppercase(),
                SetModifier::LowerFirst => {
                    let mut chars = val.chars();
                    match chars.next() {
                        Some(first) => format!("{}{}", first.to_lowercase(), chars.as_str()),
                        None => String::new(),
                    }
                }
                SetModifier::UpperFirst => {
                    let mut chars = val.chars();
                    match chars.next() {
                        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                        None => String::new(),
                    }
                }
                SetModifier::QuoteWildcard => {
                    let mut escaped = String::with_capacity(val.len());
                    for ch in val.chars() {
                        if matches!(ch, '*' | '?' | '\\') {
                            escaped.push('\\');
                        }
                        escaped.push(ch);
                    }
                    escaped
                }
                SetModifier::Length => val.chars().count().to_string(),
            };
        }
        self.vars.insert(name.to_ascii_lowercase(), val);
    }
}

/// Evaluates a parsed Sieve Script against msg, returning the ordered list of actions.
pub fn evaluate(script: &Script, msg: &SieveMessage) -> Vec<SieveAction> {
    let mut actions = Vec::new();
    let mut stopped = false;
    let mut state = EvalState::default();
    eval_block(
        &script.commands,
        msg,
        &mut state,
        &mut actions,
        &mut stopped,
    );

    let has_explicit_delivery = actions.iter().any(|a| {
        matches!(
            a,
            SieveAction::Keep
                | SieveAction::Discard
                | SieveAction::FileInto(_)
                | SieveAction::Reject(_)
                | SieveAction::Redirect(_)
        )
    });

    if !has_explicit_delivery {
        actions.push(SieveAction::Keep);
    }

    actions
}

fn eval_block(
    commands: &[Command],
    msg: &SieveMessage,
    state: &mut EvalState,
    actions: &mut Vec<SieveAction>,
    stopped: &mut bool,
) {
    for cmd in commands {
        if *stopped {
            return;
        }
        match cmd {
            Command::Require(_) => {}
            Command::Keep => actions.push(SieveAction::Keep),
            Command::Discard => actions.push(SieveAction::Discard),
            Command::Stop => {
                *stopped = true;
                return;
            }
            Command::FileInto(mailbox) => {
                actions.push(SieveAction::FileInto(state.expand(mailbox)));
            }
            Command::Redirect(addr) => actions.push(SieveAction::Redirect(state.expand(addr))),
            Command::Reject(reason) => actions.push(SieveAction::Reject(state.expand(reason))),
            Command::AddFlag(flags) => {
                actions.push(SieveAction::AddFlags(
                    flags.iter().map(|f| state.expand(f)).collect(),
                ));
            }
            Command::SetFlag(flags) => {
                actions.push(SieveAction::SetFlags(
                    flags.iter().map(|f| state.expand(f)).collect(),
                ));
            }
            Command::RemoveFlag(flags) => {
                actions.push(SieveAction::RemoveFlags(
                    flags.iter().map(|f| state.expand(f)).collect(),
                ));
            }
            Command::Set {
                modifiers,
                name,
                value,
            } => {
                state.set_var(modifiers, name, value);
            }
            Command::Vacation(params) => actions.push(SieveAction::Vacation(VacationParams {
                days: params.days,
                subject: params.subject.as_ref().map(|s| state.expand(s)),
                from: params.from.as_ref().map(|s| state.expand(s)),
                handle: params.handle.as_ref().map(|s| state.expand(s)),
                reason: state.expand(&params.reason),
            })),
            Command::If {
                branches,
                else_branch,
            } => {
                let mut matched = false;
                for (test, block) in branches {
                    if eval_test(test, msg, state) {
                        eval_block(block, msg, state, actions, stopped);
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    if let Some(block) = else_branch {
                        eval_block(block, msg, state, actions, stopped);
                    }
                }
            }
        }
    }
}

fn eval_test(test: &Test, msg: &SieveMessage, state: &mut EvalState) -> bool {
    match test {
        Test::True => true,
        Test::False => false,
        Test::Not(inner) => !eval_test(inner, msg, state),
        Test::AllOf(tests) => tests.iter().all(|t| eval_test(t, msg, state)),
        Test::AnyOf(tests) => tests.iter().any(|t| eval_test(t, msg, state)),
        Test::Exists(headers) => headers.iter().all(|h| !msg.header_values(h).is_empty()),
        Test::Header {
            match_type,
            headers,
            keys,
        } => {
            for h in headers {
                for val in msg.header_values(h) {
                    for key in keys {
                        let expanded_key = state.expand(key);
                        if let Some(captures) = match_value(val, &expanded_key, *match_type) {
                            if !captures.is_empty() {
                                state.match_vars = captures;
                            }
                            return true;
                        }
                    }
                }
            }
            false
        }
        Test::Address {
            part,
            match_type,
            headers,
            keys,
        } => {
            for h in headers {
                for raw_val in msg.header_values(h) {
                    for email in extract_emails_from_header(raw_val) {
                        let Some(candidate) = select_address_part(&email, *part) else {
                            continue;
                        };
                        for key in keys {
                            let expanded_key = state.expand(key);
                            if let Some(captures) =
                                match_value(candidate, &expanded_key, *match_type)
                            {
                                if !captures.is_empty() {
                                    state.match_vars = captures;
                                }
                                return true;
                            }
                        }
                    }
                }
            }
            false
        }
        Test::Envelope {
            part,
            match_type,
            fields,
            keys,
        } => {
            for field in fields {
                let raw = match field.to_ascii_lowercase().as_str() {
                    "from" => msg.envelope_from.as_deref(),
                    "to" => msg.envelope_to.as_deref(),
                    _ => None,
                };
                let Some(email) = raw else {
                    continue;
                };
                let Some(candidate) = select_address_part(email, *part) else {
                    continue;
                };
                for key in keys {
                    let expanded_key = state.expand(key);
                    if let Some(captures) = match_value(candidate, &expanded_key, *match_type) {
                        if !captures.is_empty() {
                            state.match_vars = captures;
                        }
                        return true;
                    }
                }
            }
            false
        }
        Test::StringTest {
            match_type,
            sources,
            keys,
        } => {
            for src in sources {
                let expanded_src = state.expand(src);
                for key in keys {
                    let expanded_key = state.expand(key);
                    if let Some(captures) = match_value(&expanded_src, &expanded_key, *match_type) {
                        if !captures.is_empty() {
                            state.match_vars = captures;
                        }
                        return true;
                    }
                }
            }
            false
        }
        Test::Environment {
            match_type,
            name,
            keys,
        } => {
            let Some(val) = msg.environment.get(name) else {
                return false;
            };
            for key in keys {
                let expanded_key = state.expand(key);
                if let Some(captures) = match_value(val, &expanded_key, *match_type) {
                    if !captures.is_empty() {
                        state.match_vars = captures;
                    }
                    return true;
                }
            }
            false
        }
        Test::Size { comparator, limit } => match comparator {
            SizeComparator::Over => msg.size > *limit,
            SizeComparator::Under => msg.size < *limit,
        },
    }
}

fn select_address_part(email: &str, part: AddressPart) -> Option<&str> {
    let trimmed = email.trim().trim_start_matches('<').trim_end_matches('>');
    let (local, domain) = trimmed.split_once('@').unwrap_or((trimmed, ""));
    match part {
        AddressPart::All => Some(trimmed),
        AddressPart::LocalPart => Some(local),
        AddressPart::Domain => Some(domain),
        AddressPart::User => Some(local.split_once('+').map_or(local, |(u, _)| u)),
        AddressPart::Detail => local.split_once('+').map(|(_, d)| d),
    }
}

fn extract_emails_from_header(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for segment in raw.split(',') {
        let trimmed = segment.trim();
        if let (Some(start), Some(end)) = (trimmed.find('<'), trimmed.rfind('>')) {
            if start < end {
                out.push(trimmed[start + 1..end].trim().to_string());
                continue;
            }
        }
        if trimmed.contains('@') {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn match_value(value: &str, pattern: &str, match_type: MatchType) -> Option<Vec<String>> {
    match match_type {
        MatchType::Is => {
            if value.eq_ignore_ascii_case(pattern) {
                Some(Vec::new())
            } else {
                None
            }
        }
        MatchType::Contains => {
            if value
                .to_ascii_lowercase()
                .contains(&pattern.to_ascii_lowercase())
            {
                Some(Vec::new())
            } else {
                None
            }
        }
        MatchType::Matches => wildcard_match_captures(value, pattern),
        MatchType::Regex => {
            let re = RegexBuilder::new(pattern)
                .case_insensitive(true)
                .size_limit(1 << 20)
                .build()
                .ok()?;
            let caps = re.captures(value)?;
            let mut out = Vec::with_capacity(caps.len());
            for i in 0..caps.len() {
                out.push(
                    caps.get(i)
                        .map_or_else(String::new, |m| m.as_str().to_string()),
                );
            }
            Some(out)
        }
    }
}

fn wildcard_match_captures(value: &str, pattern: &str) -> Option<Vec<String>> {
    let mut rx = String::from("^");
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(next) = chars.next() {
                    rx.push_str(&regex::escape(&next.to_string()));
                }
            }
            '*' => rx.push_str("(.*)"),
            '?' => rx.push_str("(.)"),
            other => rx.push_str(&regex::escape(&other.to_string())),
        }
    }
    rx.push('$');
    let re = RegexBuilder::new(&rx)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .size_limit(1 << 20)
        .build()
        .ok()?;
    let caps = re.captures(value)?;
    let mut out = Vec::with_capacity(caps.len());
    for i in 0..caps.len() {
        out.push(
            caps.get(i)
                .map_or_else(String::new, |m| m.as_str().to_string()),
        );
    }
    Some(out)
}
