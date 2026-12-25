use std::fmt::Write as _;

use mail_parser::{Address, HeaderValue, MessageParser, MimeHeaders, PartType};
use serde::{Deserialize, Serialize};

use crate::store::headers::{
    decode_charset_bytes, decode_rfc2047, decode_rfc2231_params, parse_headers_with_limits,
    split_headers_and_body, MimeLimits,
};

/// Parsed RFC 5322 email address for IMAP ENVELOPE and JMAP Email/get.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAddress {
    pub name: Option<String>,
    pub mailbox: String,
    pub host: String,
    pub email: String,
}

impl EmailAddress {
    fn from_mail_parser(addr: &mail_parser::Addr<'_>) -> Option<Self> {
        let email = addr.address()?.trim().to_string();
        let (mailbox, host) = email.split_once('@').map_or_else(
            || (email.clone(), String::new()),
            |(m, h)| (m.to_string(), h.to_string()),
        );
        Some(Self {
            name: addr.name().map(decode_rfc2047),
            mailbox,
            host,
            email,
        })
    }

    fn imap_tuple(&self) -> String {
        format!(
            "({} NIL {} {})",
            imap_nstring(self.name.as_deref()),
            imap_quote(&self.mailbox),
            imap_quote(&self.host)
        )
    }
}

/// Metadata for a MIME attachment part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub part_id: String,
    pub filename: Option<String>,
    pub content_type: String,
    pub size_bytes: usize,
    pub content_id: Option<String>,
    pub disposition: Option<String>,
}

/// Fully parsed RFC 5322 + MIME message structure for IMAP FETCH, JMAP Email/get, and FTS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedMime {
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub subject: String,
    pub date: Option<String>,
    pub from: Vec<EmailAddress>,
    pub sender: Vec<EmailAddress>,
    pub reply_to: Vec<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    pub attachments: Vec<AttachmentMeta>,
    pub all_headers: Vec<(String, String)>,
}

impl ParsedMime {
    /// Parses raw RFC 5322 / MIME bytes into structured headers, bodies, and attachments
    /// using default `DoS` bounds (`MimeLimits::default()`).
    pub fn parse(raw: &[u8]) -> Self {
        Self::parse_with_limits(raw, &MimeLimits::default())
    }

    /// Parses raw RFC 5322 / MIME bytes with explicit `DoS` bounds (max depth, max parts,
    /// max headers, max header line length, and charset/malformed-boundary recovery).
    pub fn parse_with_limits(raw: &[u8], limits: &MimeLimits) -> Self {
        let bounded = &raw[..raw.len().min(limits.max_raw_bytes)];
        let fallback_headers = parse_headers_with_limits(bounded, limits);
        let declared_charset = fallback_headers
            .content_type
            .as_deref()
            .and_then(|ct| decode_rfc2231_params(ct).remove("charset"));

        let Some(msg) = MessageParser::default().parse(bounded) else {
            let mut recovered = Self {
                message_id: fallback_headers.message_id,
                in_reply_to: fallback_headers.in_reply_to,
                subject: fallback_headers.subject,
                date: fallback_headers.date,
                all_headers: fallback_headers.all,
                ..Self::default()
            };
            recover_malformed_body(
                bounded,
                fallback_headers.content_type.as_deref(),
                declared_charset.as_deref(),
                limits,
                &mut recovered,
            );
            return recovered;
        };

        let from = extract_addresses(msg.from());
        let sender = extract_addresses(msg.sender());
        let reply_to = extract_addresses(msg.reply_to());
        let to = extract_addresses(msg.to());
        let cc = extract_addresses(msg.cc());
        let bcc = extract_addresses(msg.bcc());

        let message_id = msg
            .message_id()
            .map(|id| format!("<{id}>"))
            .or(fallback_headers.message_id);

        let in_reply_to = match msg.in_reply_to() {
            HeaderValue::Text(s) => Some(format!("<{s}>")),
            HeaderValue::TextList(list) => list.first().map(|s| format!("<{s}>")),
            _ => fallback_headers.in_reply_to,
        };

        let references = match msg.references() {
            HeaderValue::Text(s) => vec![format!("<{s}>")],
            HeaderValue::TextList(list) => list.iter().map(|s| format!("<{s}>")).collect(),
            _ => Vec::new(),
        };

        let date = msg
            .date()
            .map(mail_parser::DateTime::to_rfc822)
            .or(fallback_headers.date);

        let subject = msg
            .subject()
            .map(decode_rfc2047)
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_headers.subject);

        let mut text_body = msg.body_text(0).map(std::borrow::Cow::into_owned);
        let mut html_body = msg.body_html(0).map(std::borrow::Cow::into_owned);

        // If mail-parser produced replacement chars or empty text on a legacy charset body,
        // apply our explicit Windows-1252 / Latin-1 / fallback charset decoder.
        if text_body.is_none() && html_body.is_none() {
            let mut recovered = Self::default();
            recover_malformed_body(
                bounded,
                fallback_headers.content_type.as_deref(),
                declared_charset.as_deref(),
                limits,
                &mut recovered,
            );
            text_body = recovered.text_body;
            html_body = recovered.html_body;
        } else if let Some(ref cs) = declared_charset {
            let cs_low = cs.to_ascii_lowercase();
            if matches!(
                cs_low.as_str(),
                "windows-1252" | "cp1252" | "iso-8859-1" | "latin1" | "latin-1"
            ) {
                if let Some(ref t) = text_body {
                    if t.contains('\u{FFFD}') {
                        let (_, raw_body) = split_headers_and_body(bounded);
                        text_body = Some(decode_charset_bytes(raw_body, Some(cs)));
                    }
                }
            }
        }

        let mut attachments = Vec::new();
        for (idx, part) in msg.attachments().take(limits.max_parts).enumerate() {
            let content_type = part.content_type().map_or_else(
                || "application/octet-stream".to_string(),
                |ct| match ct.subtype() {
                    Some(sub) => format!("{}/{}", ct.ctype(), sub),
                    None => ct.ctype().to_string(),
                },
            );
            let filename = extract_part_filename(part, bounded);
            let content_id = part.content_id().map(str::to_string);
            let disposition = part.content_disposition().map(|d| d.ctype().to_string());
            attachments.push(AttachmentMeta {
                part_id: format!("att-{}", idx + 1),
                filename,
                content_type,
                size_bytes: part.contents().len(),
                content_id,
                disposition,
            });
        }

        // If mail-parser failed to see attachments due to truncated/malformed boundaries,
        // recover bounded attachments from the raw multipart stream.
        if attachments.is_empty() {
            if let Some(ct) = fallback_headers.content_type.as_deref() {
                if ct.to_ascii_lowercase().starts_with("multipart/") {
                    let mut recovered = Self::default();
                    recover_malformed_body(
                        bounded,
                        Some(ct),
                        declared_charset.as_deref(),
                        limits,
                        &mut recovered,
                    );
                    if !recovered.attachments.is_empty() {
                        attachments = recovered.attachments;
                    }
                }
            }
        }

        Self {
            message_id,
            in_reply_to,
            references,
            subject,
            date,
            from,
            sender,
            reply_to,
            to,
            cc,
            bcc,
            text_body,
            html_body,
            attachments,
            all_headers: fallback_headers.all,
        }
    }

    /// Formats the RFC 3501 / RFC 9051 IMAP ENVELOPE S-expression.
    pub fn imap_envelope(&self) -> String {
        let sender = if self.sender.is_empty() {
            &self.from
        } else {
            &self.sender
        };
        let reply_to = if self.reply_to.is_empty() {
            &self.from
        } else {
            &self.reply_to
        };

        format!(
            "({} {} {} {} {} {} {} {} {} {})",
            imap_nstring(self.date.as_deref()),
            imap_nstring((!self.subject.is_empty()).then_some(self.subject.as_str())),
            imap_addr_list(&self.from),
            imap_addr_list(sender),
            imap_addr_list(reply_to),
            imap_addr_list(&self.to),
            imap_addr_list(&self.cc),
            imap_addr_list(&self.bcc),
            imap_nstring(self.in_reply_to.as_deref()),
            imap_nstring(self.message_id.as_deref()),
        )
    }

    /// Returns decoded plain text suitable for Tantivy full-text indexing.
    pub fn searchable_text(&self) -> String {
        let mut out = String::new();
        if let Some(text) = &self.text_body {
            out.push_str(text);
        }
        if let Some(html) = &self.html_body {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&strip_html_tags(html));
        }
        out
    }

    /// Returns a short JMAP-style preview snippet (up to 256 chars).
    pub fn preview(&self) -> String {
        let text = self.searchable_text();
        let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        collapsed.chars().take(256).collect()
    }

    /// Computes an RFC 3501 / RFC 9051 IMAP BODYSTRUCTURE S-expression directly from raw RFC 5322 bytes
    /// with strict nesting-depth and part-count `DoS` bounds.
    pub fn imap_bodystructure(raw: &[u8]) -> String {
        let limits = MimeLimits::default();
        let bounded = &raw[..raw.len().min(limits.max_raw_bytes)];
        let Some(msg) = MessageParser::default().parse(bounded) else {
            let (_, body) = split_headers_and_body(bounded);
            let lines = body.iter().filter(|&&b| b == b'\n').count();
            return format!(
                "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {} {})",
                body.len(),
                lines
            );
        };

        if msg.parts.is_empty() {
            let (_, body) = split_headers_and_body(bounded);
            let lines = body.iter().filter(|&&b| b == b'\n').count();
            return format!(
                "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {} {})",
                body.len(),
                lines
            );
        }

        let mut remaining_parts = limits.max_parts;
        format_part_bodystructure(&msg, 0, 0, limits.max_nesting_depth, &mut remaining_parts)
    }
}

fn extract_part_filename(part: &mail_parser::MessagePart<'_>, raw: &[u8]) -> Option<String> {
    // Parse the part's raw headers ourselves first: mail-parser collapses
    // `filename="ascii-fallback"; filename*=UTF-8''...` down to the plain
    // fallback, losing the exact non-ASCII name. Our RFC 2231 decoder
    // prefers the extended parameter.
    if let Some(header_bytes) = raw.get(part.offset_header..part.offset_body) {
        let header_text = String::from_utf8_lossy(header_bytes);
        // Unfold continuation lines, then look at disposition/type params.
        let unfolded = header_text.replace("\r\n ", " ").replace("\r\n\t", " ");
        for (header, param) in [
            ("content-disposition:", "filename"),
            ("content-type:", "name"),
        ] {
            for line in unfolded.lines() {
                let line = line.trim_end_matches('\r');
                if line
                    .get(..header.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(header))
                {
                    if let Some(name) = decode_rfc2231_params(line).remove(param) {
                        if !name.is_empty() {
                            return Some(name);
                        }
                    }
                }
            }
        }
    }
    if let Some(name) = part.attachment_name() {
        let decoded = decode_rfc2047(name);
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    if let Some(disp) = part.content_disposition() {
        if let Some(attrs) = disp.attributes() {
            for (k, v) in attrs {
                if k.eq_ignore_ascii_case("filename") {
                    return Some(decode_rfc2047(v));
                }
            }
        }
    }
    None
}

fn recover_malformed_body(
    raw: &[u8],
    content_type: Option<&str>,
    charset: Option<&str>,
    limits: &MimeLimits,
    out: &mut ParsedMime,
) {
    let (_, body) = split_headers_and_body(raw);
    if let Some(ct) = content_type {
        let ct_lower = ct.to_ascii_lowercase();
        if ct_lower.starts_with("multipart/") {
            let params = decode_rfc2231_params(ct);
            if let Some(boundary) = params.get("boundary").filter(|b| !b.is_empty()) {
                let mut part_budget = limits.max_parts;
                recover_multipart_stream(body, boundary, 0, limits, &mut part_budget, out);
                if out.text_body.is_some() || out.html_body.is_some() || !out.attachments.is_empty()
                {
                    return;
                }
            }
        } else if ct_lower.starts_with("text/html") {
            out.html_body = Some(decode_charset_bytes(body, charset));
            return;
        }
    }

    if !body.is_empty() {
        out.text_body = Some(decode_charset_bytes(body, charset));
    }
}

fn recover_multipart_stream(
    body: &[u8],
    boundary: &str,
    depth: usize,
    limits: &MimeLimits,
    part_budget: &mut usize,
    out: &mut ParsedMime,
) {
    if depth >= limits.max_nesting_depth || *part_budget == 0 {
        return;
    }

    let marker = format!("--{boundary}");
    let marker_bytes = marker.as_bytes();
    let mut positions = Vec::new();
    let mut search_from = 0usize;
    while search_from + marker_bytes.len() <= body.len() {
        if let Some(rel) = find_subslice(&body[search_from..], marker_bytes) {
            let abs = search_from + rel;
            positions.push(abs);
            search_from = abs + marker_bytes.len();
            if positions.len() > limits.max_parts + 2 {
                break;
            }
        } else {
            break;
        }
    }

    for (i, &start) in positions.iter().enumerate() {
        if *part_budget == 0 {
            break;
        }
        let after_marker = start + marker_bytes.len();
        if body.get(after_marker..after_marker + 2) == Some(b"--") {
            // Closing boundary reached.
            break;
        }
        let part_start = skip_line_ending(body, after_marker);
        let part_end = positions.get(i + 1).copied().unwrap_or(body.len());
        if part_start >= part_end {
            continue;
        }
        let part_slice = trim_trailing_crlf(&body[part_start..part_end]);
        *part_budget = part_budget.saturating_sub(1);

        let part_headers = parse_headers_with_limits(part_slice, limits);
        let (_, part_body) = split_headers_and_body(part_slice);
        let ct = part_headers.content_type.as_deref().unwrap_or("text/plain");
        let ct_main = ct
            .split(';')
            .next()
            .unwrap_or("text/plain")
            .trim()
            .to_ascii_lowercase();
        let ct_params = decode_rfc2231_params(ct);
        let part_charset = ct_params.get("charset").map(String::as_str);

        if ct_main.starts_with("multipart/") {
            if let Some(nested_boundary) = ct_params.get("boundary").filter(|b| !b.is_empty()) {
                recover_multipart_stream(
                    part_body,
                    nested_boundary,
                    depth + 1,
                    limits,
                    part_budget,
                    out,
                );
            }
            continue;
        }

        let disp_header = part_headers
            .all
            .iter()
            .find(|(k, _)| k == "content-disposition")
            .map(|(_, v)| v.as_str());
        let disp_params = disp_header.map(decode_rfc2231_params).unwrap_or_default();
        let disp_type = disp_header
            .and_then(|d| d.split(';').next())
            .map(|s| s.trim().to_ascii_lowercase());
        let filename = disp_params
            .get("filename")
            .cloned()
            .or_else(|| ct_params.get("name").cloned());

        if disp_type.as_deref() == Some("attachment") || filename.is_some() {
            out.attachments.push(AttachmentMeta {
                part_id: format!("att-{}", out.attachments.len() + 1),
                filename,
                content_type: ct_main,
                size_bytes: part_body.len(),
                content_id: part_headers
                    .all
                    .iter()
                    .find(|(k, _)| k == "content-id")
                    .map(|(_, v)| v.clone()),
                disposition: disp_type,
            });
        } else if ct_main == "text/html" && out.html_body.is_none() {
            out.html_body = Some(decode_charset_bytes(part_body, part_charset));
        } else if ct_main.starts_with("text/") && out.text_body.is_none() {
            out.text_body = Some(decode_charset_bytes(part_body, part_charset));
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn skip_line_ending(bytes: &[u8], mut idx: usize) -> usize {
    if bytes.get(idx..idx + 2) == Some(b"\r\n") {
        idx += 2;
    } else if bytes.get(idx) == Some(&b'\n') || bytes.get(idx) == Some(&b'\r') {
        idx += 1;
    }
    idx
}

fn trim_trailing_crlf(bytes: &[u8]) -> &[u8] {
    if let Some(stripped) = bytes.strip_suffix(b"\r\n") {
        stripped
    } else if let Some(stripped) = bytes.strip_suffix(b"\n") {
        stripped
    } else {
        bytes
    }
}

fn format_part_bodystructure(
    msg: &mail_parser::Message<'_>,
    idx: usize,
    depth: usize,
    max_depth: usize,
    remaining_parts: &mut usize,
) -> String {
    if depth >= max_depth || *remaining_parts == 0 {
        return "(\"APPLICATION\" \"OCTET-STREAM\" NIL NIL NIL \"7BIT\" 0)".to_string();
    }
    *remaining_parts = remaining_parts.saturating_sub(1);

    let Some(part) = msg.parts.get(idx) else {
        return "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 0 0)".to_string();
    };

    let (ctype, subtype) = part.content_type().map_or_else(
        || ("TEXT".to_string(), "PLAIN".to_string()),
        |ct| {
            (
                ct.ctype().to_ascii_uppercase(),
                ct.subtype().unwrap_or("plain").to_ascii_uppercase(),
            )
        },
    );

    if let PartType::Multipart(children) = &part.body {
        let mut s = String::from("(");
        for &child_idx in children {
            if *remaining_parts == 0 {
                break;
            }
            s.push_str(&format_part_bodystructure(
                msg,
                child_idx,
                depth + 1,
                max_depth,
                remaining_parts,
            ));
        }
        let _ = write!(s, " {})", imap_quote(&subtype));
        return s;
    }

    let params = part.content_type().and_then(|ct| {
        let attrs = ct.attributes()?;
        if attrs.is_empty() {
            return None;
        }
        let pairs: Vec<String> = attrs
            .iter()
            .map(|(k, v)| format!("{} {}", imap_quote(&k.to_ascii_uppercase()), imap_quote(v)))
            .collect();
        Some(format!("({})", pairs.join(" ")))
    });
    let params_str = params.unwrap_or_else(|| {
        if ctype == "TEXT" {
            "(\"CHARSET\" \"UTF-8\")".to_string()
        } else {
            "NIL".to_string()
        }
    });

    let content_id = imap_nstring(part.content_id());
    let description = imap_nstring(part.content_description());
    let encoding = part
        .content_transfer_encoding()
        .map_or_else(|| "7BIT".to_string(), str::to_ascii_uppercase);

    let raw_slice = part.contents();
    let size = raw_slice.len();
    let lines = raw_slice.iter().filter(|&&b| b == b'\n').count();

    let disposition = part.content_disposition().map_or_else(
        || "NIL".to_string(),
        |d| {
            let disp_params = d.attributes().and_then(|attrs| {
                if attrs.is_empty() {
                    return None;
                }
                let pairs: Vec<String> = attrs
                    .iter()
                    .map(|(k, v)| {
                        format!("{} {}", imap_quote(&k.to_ascii_uppercase()), imap_quote(v))
                    })
                    .collect();
                Some(format!("({})", pairs.join(" ")))
            });
            format!(
                "({} {})",
                imap_quote(&d.ctype().to_ascii_uppercase()),
                disp_params.unwrap_or_else(|| "NIL".to_string())
            )
        },
    );

    if ctype == "TEXT" {
        format!(
            "({} {} {} {} {} {} {} {} NIL {} NIL NIL)",
            imap_quote(&ctype),
            imap_quote(&subtype),
            params_str,
            content_id,
            description,
            imap_quote(&encoding),
            size,
            lines,
            disposition
        )
    } else {
        format!(
            "({} {} {} {} {} {} {} NIL {} NIL NIL)",
            imap_quote(&ctype),
            imap_quote(&subtype),
            params_str,
            content_id,
            description,
            imap_quote(&encoding),
            size,
            disposition
        )
    }
}

/// Extracts only the requested header lines (or all except them when negate is true),
/// terminated with CRLF CRLF per RFC 3501 BODY[HEADER.FIELDS (...)].
pub fn extract_header_fields(raw: &[u8], fields: &[String], negate: bool) -> Vec<u8> {
    let (header_bytes, _) = split_headers_and_body(raw);
    let header_str = String::from_utf8_lossy(header_bytes);
    let wanted: Vec<String> = fields.iter().map(|f| f.to_ascii_lowercase()).collect();

    let mut out = String::new();
    let mut keep_current = false;

    for line in header_str.lines() {
        let clean = line.trim_end_matches('\r');
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with(' ') || clean.starts_with('\t') {
            if keep_current {
                out.push_str(clean);
                out.push_str("\r\n");
            }
        } else if let Some((name, _)) = clean.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let matched = wanted.iter().any(|w| w == &lower);
            keep_current = if negate { !matched } else { matched };
            if keep_current {
                out.push_str(clean);
                out.push_str("\r\n");
            }
        } else {
            keep_current = false;
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Extracts a numbered IMAP MIME section such as "1", "2", or "1.2".
pub fn extract_mime_part(raw: &[u8], section: &str) -> Option<Vec<u8>> {
    let limits = MimeLimits::default();
    let bounded = &raw[..raw.len().min(limits.max_raw_bytes)];
    let msg = MessageParser::default().parse(bounded)?;
    let path: Vec<usize> = section
        .split('.')
        .map(|s| s.parse::<usize>().ok())
        .collect::<Option<Vec<_>>>()?;
    if path.is_empty() || path.len() > limits.max_nesting_depth {
        return None;
    }

    let mut current_idx: usize = 0;
    for (depth, &one_based) in path.iter().enumerate() {
        if one_based == 0 {
            return None;
        }
        let part = msg.parts.get(current_idx)?;
        if let PartType::Multipart(children) = &part.body {
            let child = *children.get(one_based - 1)?;
            current_idx = child;
        } else {
            if depth == 0 && one_based == 1 && path.len() == 1 {
                return Some(part.contents().to_vec());
            }
            return None;
        }
    }

    msg.parts.get(current_idx).map(|p| p.contents().to_vec())
}

/// Strips HTML tags into plain whitespace-separated text for search indexing & previews.
pub fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => {
                in_tag = false;
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_addresses(addr: Option<&Address<'_>>) -> Vec<EmailAddress> {
    let Some(addr) = addr else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match addr {
        Address::List(list) => {
            for a in list {
                if let Some(parsed) = EmailAddress::from_mail_parser(a) {
                    out.push(parsed);
                }
            }
        }
        Address::Group(groups) => {
            for g in groups {
                for a in &g.addresses {
                    if let Some(parsed) = EmailAddress::from_mail_parser(a) {
                        out.push(parsed);
                    }
                }
            }
        }
    }
    out
}

fn imap_addr_list(addrs: &[EmailAddress]) -> String {
    if addrs.is_empty() {
        return "NIL".to_string();
    }
    let items: Vec<String> = addrs.iter().map(EmailAddress::imap_tuple).collect();
    format!("({})", items.join(" "))
}

fn imap_nstring(s: Option<&str>) -> String {
    s.map_or_else(|| "NIL".to_string(), imap_quote)
}

fn imap_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}
