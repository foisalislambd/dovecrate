//! Minimal WBXML (WAP Binary XML) codec for Exchange `ActiveSync`,
//! implementing the subset of \[MS-ASWBXML\] the mail commands need:
//! code-page switching, inline strings, and opaque data. EAS payloads
//! carry no attributes, so attribute lists are rejected on decode.
//!
//! Token values below are from the \[MS-ASWBXML\] code-page tables
//! (`AirSync` 0, Email 2, Move 5, `GetItemEstimate` 6, `FolderHierarchy` 7,
//! Ping 13, Provision 14, Search 15, `AirSyncBase` 17,
//! `ItemOperations` 20, `ComposeMail` 21).

/// One WBXML element: a `(code page, token)` tag with optional text,
/// opaque bytes, and child elements.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Element {
    /// WBXML code page (namespace) of the tag.
    pub page: u8,
    /// Tag token within the code page.
    pub token: u8,
    /// Inline string content, if any.
    pub text: Option<String>,
    /// Opaque (binary) content, if any (e.g. `ComposeMail` `Mime`).
    pub opaque: Option<Vec<u8>>,
    /// Child elements.
    pub children: Vec<Element>,
}

impl Element {
    /// Element with child elements.
    pub fn new(page: u8, token: u8, children: Vec<Element>) -> Self {
        Self {
            page,
            token,
            text: None,
            opaque: None,
            children,
        }
    }

    /// Element with text content.
    pub fn text(page: u8, token: u8, text: impl Into<String>) -> Self {
        Self {
            page,
            token,
            text: Some(text.into()),
            opaque: None,
            children: Vec::new(),
        }
    }

    /// Empty element (no content).
    pub fn empty(page: u8, token: u8) -> Self {
        Self {
            page,
            token,
            text: None,
            opaque: None,
            children: Vec::new(),
        }
    }

    /// First direct child with the given page/token.
    pub fn child(&self, page: u8, token: u8) -> Option<&Element> {
        self.children
            .iter()
            .find(|c| c.page == page && c.token == token)
    }

    /// All direct children with the given page/token.
    pub fn children_named(&self, page: u8, token: u8) -> Vec<&Element> {
        self.children
            .iter()
            .filter(|c| c.page == page && c.token == token)
            .collect()
    }

    /// Text of the first direct child with the given page/token.
    pub fn child_text(&self, page: u8, token: u8) -> Option<&str> {
        self.child(page, token)
            .and_then(|c| c.text.as_deref())
            .map(str::trim)
    }

    /// Text content parsed as an integer.
    pub fn text_i64(&self) -> Option<i64> {
        self.text.as_deref().and_then(|t| t.trim().parse().ok())
    }
}

/// Code page 0: `AirSync`.
pub mod airsync {
    /// Code page number.
    pub const PAGE: u8 = 0;
    /// `Sync`
    pub const SYNC: u8 = 0x05;
    /// `Responses`
    pub const RESPONSES: u8 = 0x06;
    /// `Add`
    pub const ADD: u8 = 0x07;
    /// `Change`
    pub const CHANGE: u8 = 0x08;
    /// `Delete`
    pub const DELETE: u8 = 0x09;
    /// `Fetch`
    pub const FETCH: u8 = 0x0A;
    /// `SyncKey`
    pub const SYNC_KEY: u8 = 0x0B;
    /// `ClientId`
    pub const CLIENT_ID: u8 = 0x0C;
    /// `ServerId`
    pub const SERVER_ID: u8 = 0x0D;
    /// `Status`
    pub const STATUS: u8 = 0x0E;
    /// `Collection`
    pub const COLLECTION: u8 = 0x0F;
    /// `Class`
    pub const CLASS: u8 = 0x10;
    /// `CollectionId`
    pub const COLLECTION_ID: u8 = 0x12;
    /// `GetChanges`
    pub const GET_CHANGES: u8 = 0x13;
    /// `MoreAvailable`
    pub const MORE_AVAILABLE: u8 = 0x14;
    /// `WindowSize`
    pub const WINDOW_SIZE: u8 = 0x15;
    /// `Commands`
    pub const COMMANDS: u8 = 0x16;
    /// `Options`
    pub const OPTIONS: u8 = 0x17;
    /// `FilterType`
    pub const FILTER_TYPE: u8 = 0x18;
    /// `Collections`
    pub const COLLECTIONS: u8 = 0x1C;
    /// `ApplicationData`
    pub const APPLICATION_DATA: u8 = 0x1D;
    /// `DeletesAsMoves`
    pub const DELETES_AS_MOVES: u8 = 0x1E;
    /// `Supported`
    pub const SUPPORTED: u8 = 0x20;
}

/// Code page 2: Email.
pub mod email {
    /// Code page number.
    pub const PAGE: u8 = 2;
    /// `DateReceived`
    pub const DATE_RECEIVED: u8 = 0x0F;
    /// `DisplayTo`
    pub const DISPLAY_TO: u8 = 0x11;
    /// `Importance`
    pub const IMPORTANCE: u8 = 0x12;
    /// `MessageClass`
    pub const MESSAGE_CLASS: u8 = 0x13;
    /// `Subject`
    pub const SUBJECT: u8 = 0x14;
    /// `Read`
    pub const READ: u8 = 0x15;
    /// `To`
    pub const TO: u8 = 0x16;
    /// `Cc`
    pub const CC: u8 = 0x17;
    /// `From`
    pub const FROM: u8 = 0x18;
    /// `ReplyTo`
    pub const REPLY_TO: u8 = 0x19;
}

/// Code page 5: Move.
pub mod move_items {
    /// Code page number.
    pub const PAGE: u8 = 5;
    /// `MoveItems`
    pub const MOVE_ITEMS: u8 = 0x05;
    /// `Move`
    pub const MOVE: u8 = 0x06;
    /// `SrcMsgId`
    pub const SRC_MSG_ID: u8 = 0x07;
    /// `SrcFldId`
    pub const SRC_FLD_ID: u8 = 0x08;
    /// `DstFldId`
    pub const DST_FLD_ID: u8 = 0x09;
    /// `Response`
    pub const RESPONSE: u8 = 0x0A;
    /// `Status`
    pub const STATUS: u8 = 0x0B;
    /// `DstMsgId`
    pub const DST_MSG_ID: u8 = 0x0C;
}

/// Code page 6: `GetItemEstimate`.
pub mod item_estimate {
    /// Code page number.
    pub const PAGE: u8 = 6;
    /// `GetItemEstimate`
    pub const GET_ITEM_ESTIMATE: u8 = 0x05;
    /// `Collections`
    pub const COLLECTIONS: u8 = 0x07;
    /// `Collection`
    pub const COLLECTION: u8 = 0x08;
    /// `Class`
    pub const CLASS: u8 = 0x09;
    /// `CollectionId`
    pub const COLLECTION_ID: u8 = 0x0A;
    /// `Estimate`
    pub const ESTIMATE: u8 = 0x0C;
    /// `Response`
    pub const RESPONSE: u8 = 0x0D;
    /// `Status`
    pub const STATUS: u8 = 0x0E;
}

/// Code page 7: `FolderHierarchy`.
pub mod folder {
    /// Code page number.
    pub const PAGE: u8 = 7;
    /// `DisplayName`
    pub const DISPLAY_NAME: u8 = 0x07;
    /// `ServerId`
    pub const SERVER_ID: u8 = 0x08;
    /// `ParentId`
    pub const PARENT_ID: u8 = 0x09;
    /// `Type`
    pub const TYPE: u8 = 0x0A;
    /// `Status`
    pub const STATUS: u8 = 0x0C;
    /// `Changes`
    pub const CHANGES: u8 = 0x0E;
    /// `Add`
    pub const ADD: u8 = 0x0F;
    /// `Delete`
    pub const DELETE: u8 = 0x10;
    /// `Update`
    pub const UPDATE: u8 = 0x11;
    /// `SyncKey`
    pub const SYNC_KEY: u8 = 0x12;
    /// `FolderCreate`
    pub const FOLDER_CREATE: u8 = 0x13;
    /// `FolderDelete`
    pub const FOLDER_DELETE: u8 = 0x14;
    /// `FolderUpdate`
    pub const FOLDER_UPDATE: u8 = 0x15;
    /// `FolderSync`
    pub const FOLDER_SYNC: u8 = 0x16;
    /// `Count`
    pub const COUNT: u8 = 0x17;
}

/// Code page 13: Ping.
pub mod ping {
    /// Code page number.
    pub const PAGE: u8 = 13;
    /// `Ping`
    pub const PING: u8 = 0x05;
    /// `Status`
    pub const STATUS: u8 = 0x07;
    /// `HeartbeatInterval`
    pub const HEARTBEAT_INTERVAL: u8 = 0x08;
    /// `Folders`
    pub const FOLDERS: u8 = 0x09;
    /// `Folder`
    pub const FOLDER: u8 = 0x0A;
    /// `Id`
    pub const ID: u8 = 0x0B;
    /// `Class`
    pub const CLASS: u8 = 0x0C;
}

/// Code page 14: Provision.
pub mod provision {
    /// Code page number.
    pub const PAGE: u8 = 14;
    /// `Provision`
    pub const PROVISION: u8 = 0x05;
    /// `Policies`
    pub const POLICIES: u8 = 0x06;
    /// `Policy`
    pub const POLICY: u8 = 0x07;
    /// `PolicyType`
    pub const POLICY_TYPE: u8 = 0x08;
    /// `PolicyKey`
    pub const POLICY_KEY: u8 = 0x09;
    /// `Data`
    pub const DATA: u8 = 0x0A;
    /// `Status`
    pub const STATUS: u8 = 0x0B;
    /// `EASProvisionDoc`
    pub const EAS_PROVISION_DOC: u8 = 0x0D;
}

/// Code page 17: `AirSyncBase`.
pub mod airsync_base {
    /// Code page number.
    pub const PAGE: u8 = 17;
    /// `BodyPreference`
    pub const BODY_PREFERENCE: u8 = 0x05;
    /// `Type`
    pub const TYPE: u8 = 0x06;
    /// `TruncationSize`
    pub const TRUNCATION_SIZE: u8 = 0x07;
    /// `AllOrNone`
    pub const ALL_OR_NONE: u8 = 0x08;
    /// `Body`
    pub const BODY: u8 = 0x0A;
    /// `Data`
    pub const DATA: u8 = 0x0B;
    /// `EstimatedDataSize`
    pub const ESTIMATED_DATA_SIZE: u8 = 0x0C;
    /// `Truncated`
    pub const TRUNCATED: u8 = 0x0D;
    /// `Attachments`
    pub const ATTACHMENTS: u8 = 0x0E;
    /// `Attachment`
    pub const ATTACHMENT: u8 = 0x0F;
    /// `DisplayName`
    pub const DISPLAY_NAME: u8 = 0x10;
    /// `FileReference`
    pub const FILE_REFERENCE: u8 = 0x11;
    /// `Method`
    pub const METHOD: u8 = 0x12;
    /// `ContentId`
    pub const CONTENT_ID: u8 = 0x13;
    /// `IsInline`
    pub const IS_INLINE: u8 = 0x15;
    /// `NativeBodyType`
    pub const NATIVE_BODY_TYPE: u8 = 0x16;
    /// `ContentType`
    pub const CONTENT_TYPE: u8 = 0x17;
    /// `Preview`
    pub const PREVIEW: u8 = 0x18;
}

/// Code page 15: Search.
pub mod search {
    /// Code page number.
    pub const PAGE: u8 = 15;
    /// `Search`
    pub const SEARCH: u8 = 0x05;
    /// `Store`
    pub const STORE: u8 = 0x07;
    /// `Name`
    pub const NAME: u8 = 0x08;
    /// `Query`
    pub const QUERY: u8 = 0x09;
    /// `Options`
    pub const OPTIONS: u8 = 0x0A;
    /// `Range`
    pub const RANGE: u8 = 0x0B;
    /// `Status`
    pub const STATUS: u8 = 0x0C;
    /// `Response`
    pub const RESPONSE: u8 = 0x0D;
    /// `Result`
    pub const RESULT: u8 = 0x0E;
    /// `Properties`
    pub const PROPERTIES: u8 = 0x0F;
    /// `Total`
    pub const TOTAL: u8 = 0x10;
    /// `EqualTo`
    pub const EQUAL_TO: u8 = 0x11;
    /// `Value`
    pub const VALUE: u8 = 0x12;
    /// `And`
    pub const AND: u8 = 0x13;
    /// `Or`
    pub const OR: u8 = 0x14;
    /// `FreeText`
    pub const FREE_TEXT: u8 = 0x15;
    /// `LongId`
    pub const LONG_ID: u8 = 0x18;
}

/// Code page 20: `ItemOperations`.
pub mod item_operations {
    /// Code page number.
    pub const PAGE: u8 = 20;
    /// `ItemOperations`
    pub const ITEM_OPERATIONS: u8 = 0x05;
    /// `Fetch`
    pub const FETCH: u8 = 0x06;
    /// `Store`
    pub const STORE: u8 = 0x07;
    /// `Options`
    pub const OPTIONS: u8 = 0x08;
    /// `Range`
    pub const RANGE: u8 = 0x09;
    /// `Total`
    pub const TOTAL: u8 = 0x0A;
    /// `Properties`
    pub const PROPERTIES: u8 = 0x0B;
    /// `Data`
    pub const DATA: u8 = 0x0C;
    /// `Status`
    pub const STATUS: u8 = 0x0D;
    /// `Response`
    pub const RESPONSE: u8 = 0x0E;
    /// `EmptyFolderContents`
    pub const EMPTY_FOLDER_CONTENTS: u8 = 0x12;
}

/// Code page 21: `ComposeMail`.
pub mod compose_mail {
    /// Code page number.
    pub const PAGE: u8 = 21;
    /// `SendMail`
    pub const SEND_MAIL: u8 = 0x05;
    /// `SmartForward`
    pub const SMART_FORWARD: u8 = 0x06;
    /// `SmartReply`
    pub const SMART_REPLY: u8 = 0x07;
    /// `SaveInSentItems`
    pub const SAVE_IN_SENT_ITEMS: u8 = 0x08;
    /// `ReplaceMime`
    pub const REPLACE_MIME: u8 = 0x09;
    /// `Source`
    pub const SOURCE: u8 = 0x0B;
    /// `FolderId`
    pub const FOLDER_ID: u8 = 0x0C;
    /// `ItemId`
    pub const ITEM_ID: u8 = 0x0D;
    /// `Mime`
    pub const MIME: u8 = 0x10;
    /// `ClientId`
    pub const CLIENT_ID: u8 = 0x11;
    /// `Status`
    pub const STATUS: u8 = 0x12;
}

const SWITCH_PAGE: u8 = 0x00;
const END: u8 = 0x01;
const ENTITY: u8 = 0x02;
const STR_I: u8 = 0x03;
const OPAQUE: u8 = 0xC3;
const STR_T: u8 = 0x83;

/// Encodes an element tree as a WBXML document
/// (version 1.3, public id 1, UTF-8, no string table — the header
/// Exchange `ActiveSync` uses).
pub fn encode(root: &Element) -> Vec<u8> {
    let mut out = vec![0x03, 0x01, 0x6A, 0x00];
    let mut page = 0_u8;
    encode_element(root, &mut page, &mut out);
    out
}

fn encode_element(el: &Element, page: &mut u8, out: &mut Vec<u8>) {
    if el.page != *page {
        out.push(SWITCH_PAGE);
        out.push(el.page);
        *page = el.page;
    }
    let has_content = el.text.is_some() || el.opaque.is_some() || !el.children.is_empty();
    out.push(if has_content {
        el.token | 0x40
    } else {
        el.token
    });
    if !has_content {
        return;
    }
    if let Some(text) = &el.text {
        out.push(STR_I);
        // STR_I is NUL-terminated; strip NULs from content.
        out.extend(text.bytes().filter(|b| *b != 0));
        out.push(0x00);
    }
    if let Some(opaque) = &el.opaque {
        out.push(OPAQUE);
        encode_mb_u32(opaque.len() as u32, out);
        out.extend_from_slice(opaque);
    }
    for child in &el.children {
        encode_element(child, page, out);
    }
    out.push(END);
}

fn encode_mb_u32(mut value: u32, out: &mut Vec<u8>) {
    let mut buf = [0_u8; 5];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    let end = buf.len() - 1;
    for b in &mut buf[i..end] {
        *b |= 0x80;
    }
    out.extend_from_slice(&buf[i..]);
}

/// Decodes a WBXML document into an element tree.
/// Returns an error string for malformed input.
pub fn decode(data: &[u8]) -> Result<Element, String> {
    let mut dec = Decoder {
        data,
        pos: 0,
        page: 0,
        string_table: Vec::new(),
    };
    dec.decode_document()
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    page: u8,
    string_table: Vec<u8>,
}

impl Decoder<'_> {
    fn next_byte(&mut self) -> Result<u8, String> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| "unexpected end of WBXML".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn mb_u32(&mut self) -> Result<u32, String> {
        let mut value: u32 = 0;
        for _ in 0..5 {
            let b = self.next_byte()?;
            value = (value << 7) | u32::from(b & 0x7F);
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("WBXML multi-byte integer too long".into())
    }

    fn decode_document(&mut self) -> Result<Element, String> {
        // Header: version, public id (mb; 0 means a literal follows),
        // charset (mb), string table length (mb) + table.
        let _version = self.next_byte()?;
        let public_id = self.mb_u32()?;
        if public_id == 0 {
            let _literal_index = self.mb_u32()?;
        }
        let _charset = self.mb_u32()?;
        let table_len = self.mb_u32()? as usize;
        if self.pos + table_len > self.data.len() {
            return Err("WBXML string table overruns document".into());
        }
        self.string_table = self.data[self.pos..self.pos + table_len].to_vec();
        self.pos += table_len;
        self.decode_element(0)
    }

    fn decode_element(&mut self, depth: usize) -> Result<Element, String> {
        if depth > 64 {
            return Err("WBXML nesting too deep".into());
        }
        loop {
            let tag = self.next_byte()?;
            if tag == SWITCH_PAGE {
                self.page = self.next_byte()?;
                continue;
            }
            if tag == END {
                return Err("unexpected WBXML END".into());
            }
            if tag & 0x80 != 0 {
                return Err("WBXML attributes are not used by ActiveSync".into());
            }
            let has_content = tag & 0x40 != 0;
            let token = tag & 0x3F;
            let mut el = Element::empty(self.page, token);
            if has_content {
                self.decode_content(&mut el, depth)?;
            }
            return Ok(el);
        }
    }

    fn decode_content(&mut self, el: &mut Element, depth: usize) -> Result<(), String> {
        loop {
            let peek = *self
                .data
                .get(self.pos)
                .ok_or_else(|| "unexpected end of WBXML content".to_string())?;
            match peek {
                END => {
                    self.pos += 1;
                    return Ok(());
                }
                SWITCH_PAGE => {
                    self.pos += 1;
                    self.page = self.next_byte()?;
                }
                STR_I => {
                    self.pos += 1;
                    let start = self.pos;
                    while self.pos < self.data.len() && self.data[self.pos] != 0 {
                        self.pos += 1;
                    }
                    let text = String::from_utf8_lossy(&self.data[start..self.pos]).into_owned();
                    self.pos += 1; // NUL terminator
                    match &mut el.text {
                        Some(existing) => existing.push_str(&text),
                        None => el.text = Some(text),
                    }
                }
                STR_T => {
                    self.pos += 1;
                    let offset = self.mb_u32()? as usize;
                    let slice = self
                        .string_table
                        .get(offset..)
                        .ok_or_else(|| "WBXML string table offset out of range".to_string())?;
                    let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
                    let text = String::from_utf8_lossy(&slice[..end]).into_owned();
                    match &mut el.text {
                        Some(existing) => existing.push_str(&text),
                        None => el.text = Some(text),
                    }
                }
                OPAQUE => {
                    self.pos += 1;
                    let len = self.mb_u32()? as usize;
                    if self.pos + len > self.data.len() {
                        return Err("WBXML opaque data overruns document".into());
                    }
                    el.opaque = Some(self.data[self.pos..self.pos + len].to_vec());
                    self.pos += len;
                }
                ENTITY => {
                    self.pos += 1;
                    let code = self.mb_u32()?;
                    if let Some(ch) = char::from_u32(code) {
                        el.text.get_or_insert_with(String::new).push(ch);
                    }
                }
                _ => {
                    let child = self.decode_element(depth + 1)?;
                    el.children.push(child);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_folder_sync() {
        let doc = Element::new(
            folder::PAGE,
            folder::FOLDER_SYNC,
            vec![Element::text(folder::PAGE, folder::SYNC_KEY, "0")],
        );
        let bytes = encode(&doc);
        // Header + switch page 7 + FolderSync|content + SyncKey|content
        // + STR_I "0" + END + END
        assert_eq!(
            bytes,
            vec![0x03, 0x01, 0x6A, 0x00, 0x00, 0x07, 0x56, 0x52, 0x03, b'0', 0x00, 0x01, 0x01]
        );
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded, doc);
    }

    #[test]
    fn roundtrip_mixed_pages_and_opaque() {
        let mut mime = Element::empty(compose_mail::PAGE, compose_mail::MIME);
        mime.opaque = Some(b"Subject: hi\r\n\r\nbody".to_vec());
        let doc = Element::new(
            airsync::PAGE,
            airsync::SYNC,
            vec![
                Element::new(
                    airsync::PAGE,
                    airsync::COLLECTIONS,
                    vec![Element::new(
                        airsync::PAGE,
                        airsync::COLLECTION,
                        vec![
                            Element::text(airsync::PAGE, airsync::SYNC_KEY, "s:3:9"),
                            Element::text(email::PAGE, email::SUBJECT, "héllo"),
                        ],
                    )],
                ),
                mime,
            ],
        );
        let decoded = decode(&encode(&doc)).unwrap();
        assert_eq!(decoded, doc);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[0x03, 0x01]).is_err());
        assert!(decode(&[0x03, 0x01, 0x6A, 0x00, 0x01]).is_err());
    }
}
