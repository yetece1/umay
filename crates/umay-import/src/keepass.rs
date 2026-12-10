//! KeePass 2 XML export and KeePassXC CSV export.
//!
//! KeePass XML (File > Export > KeePass XML (2.x)):
//! `KeePassFile/Root/Group(/Group)*/Entry` with `String` key/value pairs,
//! `Times` and `History`. Groups become one tag (`Work/Servers`); history
//! entries become password history; entries in the recycle bin are skipped.
//! An entry with no user name, password, URL or TOTP becomes a note.
//!
//! The XML parser is hardened (I1): a document with a `DOCTYPE` is refused,
//! so no DTD, entity declaration or external entity is ever processed; only
//! the five predefined entities and character references are resolved;
//! nesting depth and node count are bounded.

use std::collections::BTreeMap;

use quick_xml::events::Event;
use umay_vault::model::{
    CustomField, Extra, FieldType, ItemData, ItemKind, KindBody, Login, MAX_PASSWORD_HISTORY, Note, SecretText,
    UrlEntry,
};

use crate::csvutil::{Table, get};
use crate::{ImportError, Imported, MAX_LIST, NewItem, Warning, WarningKind, clean, date, exact};

/// Deepest element nesting accepted.
const MAX_DEPTH: usize = 128;
/// Most elements accepted in one document.
const MAX_NODES: usize = 4_000_000;

/// A minimal element tree.
#[derive(Default)]
struct Node {
    name: String,
    /// `true` if the element had `Protected="True"` (an encrypted KDBX value).
    encrypted: bool,
    /// `true` if the element had `ProtectInMemory="True"` (a secret value).
    protect: bool,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }
    fn text_of(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }
}

fn malformed(why: &str) -> ImportError {
    ImportError::Malformed(why.into())
}

fn is_true(v: &str) -> bool {
    v.trim().eq_ignore_ascii_case("true")
}

/// Parses XML into a tree with the limits described in the module docs.
fn parse_xml(text: &str) -> Result<Node, ImportError> {
    let mut reader = quick_xml::Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut stack: Vec<Node> = vec![Node::default()];
    let mut nodes = 0usize;
    loop {
        let ev = reader.read_event().map_err(|e| {
            ImportError::Malformed(format!("XML error at byte {}: {}", reader.error_position(), short(&e)))
        })?;
        match ev {
            Event::DocType(_) => return Err(malformed("XML with a DOCTYPE is not accepted")),
            Event::Start(e) => open(&mut stack, &mut nodes, &e)?,
            Event::Empty(e) => {
                open(&mut stack, &mut nodes, &e)?;
                pop(&mut stack)?;
            }
            Event::End(_) => pop(&mut stack)?,
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&t.xml10_content());
                }
            }
            Event::CData(c) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&c.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                let ch = match r.resolve_char_ref().map_err(|_| malformed("bad character reference"))? {
                    Some(c) => c,
                    None => match &*r {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => return Err(malformed("unknown XML entity")),
                    },
                };
                if let Some(top) = stack.last_mut() {
                    top.text.push(ch);
                }
            }
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }
    if stack.len() != 1 {
        return Err(malformed("unexpected end of XML"));
    }
    stack.pop().ok_or_else(|| malformed("empty XML"))
}

/// Pushes a new element (with its relevant attributes) onto the stack.
fn open(stack: &mut Vec<Node>, nodes: &mut usize, e: &quick_xml::events::BytesStart<'_>) -> Result<(), ImportError> {
    *nodes += 1;
    if *nodes > MAX_NODES || stack.len() > MAX_DEPTH {
        return Err(malformed("XML is too large or too deeply nested"));
    }
    let mut node = Node { name: e.local_name().as_ref().to_owned(), ..Node::default() };
    for a in e.attributes() {
        let a = a.map_err(|_| malformed("bad XML attribute"))?;
        let v =
            a.normalized_value(quick_xml::XmlVersion::Implicit1_0).map_err(|_| malformed("bad XML attribute value"))?;
        match a.key.local_name().as_ref() {
            "Protected" => node.encrypted = is_true(&v),
            "ProtectInMemory" => node.protect = is_true(&v),
            _ => {}
        }
    }
    stack.push(node);
    Ok(())
}

fn short(e: &quick_xml::Error) -> String {
    // quick-xml errors can quote input; keep only the kind.
    match e {
        quick_xml::Error::Syntax(_) => "syntax error".into(),
        quick_xml::Error::IllFormed(_) => "ill-formed document".into(),
        quick_xml::Error::Encoding(_) => "invalid encoding".into(),
        quick_xml::Error::Escape(_) => "invalid escape".into(),
        _ => "invalid XML".into(),
    }
}

fn pop(stack: &mut Vec<Node>) -> Result<(), ImportError> {
    if stack.len() < 2 {
        return Err(malformed("unbalanced XML"));
    }
    let n = stack.pop().ok_or_else(|| malformed("unbalanced XML"))?;
    if let Some(parent) = stack.last_mut() {
        parent.children.push(n);
    }
    Ok(())
}

/// KeePass times: ISO 8601, or (KDBX 4) base64 of seconds since 0001-01-01 (u64 LE).
fn keepass_time(s: &str) -> Option<i64> {
    if let Some(t) = date::parse(s) {
        return Some(t);
    }
    let raw = decode_base64(s.trim())?;
    let b: [u8; 8] = raw.as_slice().try_into().ok()?;
    let secs = i64::try_from(u64::from_le_bytes(b)).ok()?;
    secs.checked_sub(62_135_596_800)
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if s.len() > 1024 {
        return None;
    }
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = u32::try_from(A.iter().position(|x| *x == c)?).ok()?;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

const STANDARD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

struct Fields {
    values: BTreeMap<String, (String, bool)>,
    order: Vec<String>,
}

fn entry_fields(entry: &Node) -> Result<Fields, ImportError> {
    let mut f = Fields { values: BTreeMap::new(), order: Vec::new() };
    for s in entry.children("String") {
        let Some(key) = s.text_of("Key") else { continue };
        let Some(v) = s.child("Value") else { continue };
        if v.encrypted {
            return Err(malformed(
                "the XML holds encrypted values; export from KeePass with File > Export > KeePass XML (2.x)",
            ));
        }
        if !f.values.contains_key(key) {
            f.order.push(key.to_owned());
        }
        f.values.insert(key.to_owned(), (v.text.clone(), v.protect));
    }
    Ok(f)
}

/// TOTP from KeePassXC's `otp` field or KeePass 2.47+ `TimeOtp-*` fields.
/// Returns the keys it consumed.
fn entry_totp(
    f: &Fields,
    title: &str,
    index: usize,
    warnings: &mut Vec<Warning>,
) -> (Option<umay_vault::model::TotpParams>, Vec<&'static str>) {
    if let Some((v, _)) = f.values.get("otp").filter(|(v, _)| !v.trim().is_empty()) {
        return match crate::totp(v, title, index, warnings) {
            Some(p) => (Some(p), vec!["otp"]),
            None => (None, Vec::new()),
        };
    }
    let get = |k: &str| f.values.get(k).map(|(v, _)| v.trim());
    let secret = if let Some(b32) = get("TimeOtp-Secret-Base32") {
        crate::base32_secret(b32)
    } else if let Some(hex) = get("TimeOtp-Secret-Hex") {
        crate::hex_secret(hex)
    } else if let Some(utf8) = get("TimeOtp-Secret") {
        Some(utf8.as_bytes().to_vec())
    } else {
        return (None, Vec::new());
    };
    let alg = match get("TimeOtp-Algorithm").unwrap_or("HMAC-SHA-1") {
        "HMAC-SHA-256" => umay_totp::Algorithm::Sha256,
        "HMAC-SHA-512" => umay_totp::Algorithm::Sha512,
        _ => umay_totp::Algorithm::Sha1,
    };
    let digits = get("TimeOtp-Length").and_then(|d| d.parse().ok()).unwrap_or(umay_totp::DEFAULT_DIGITS);
    let period = get("TimeOtp-Period").and_then(|p| p.parse().ok()).unwrap_or(umay_totp::DEFAULT_PERIOD);
    let Some(t) = secret.and_then(|s| umay_totp::Totp::new(&s, alg, digits, period).ok()) else {
        warnings.push(Warning::item(index, Some(title), WarningKind::TotpNotUnderstood));
        return (None, Vec::new());
    };
    let used = vec![
        "TimeOtp-Secret-Base32",
        "TimeOtp-Secret-Hex",
        "TimeOtp-Secret",
        "TimeOtp-Algorithm",
        "TimeOtp-Length",
        "TimeOtp-Period",
    ];
    (Some(crate::totp_params(&t)), used)
}

struct Walk<'a> {
    out: &'a mut Imported,
    recycle_bin: Option<String>,
    skipped_recycled: usize,
    attachments: usize,
}

fn convert_entry(w: &mut Walk<'_>, entry: &Node, tag: Option<&str>) -> Result<(), ImportError> {
    let index = w.out.items.len() + w.out.warnings.len();
    let f = entry_fields(entry)?;
    let warnings = &mut w.out.warnings;
    let raw = |k: &str| f.values.get(k).map(|(v, _)| v.as_str());
    let title = clean(raw("Title"), "title", index, warnings).unwrap_or_else(|| "Untitled".into());
    let username = clean(raw("UserName"), "user name", index, warnings);
    let password = exact(raw("Password"), "password", index, warnings);
    let notes = exact(raw("Notes"), "notes", index, warnings);
    let (totp, used) = entry_totp(&f, &title, index, warnings);
    let mut urls = Vec::new();
    let mut custom = Vec::new();
    for key in &f.order {
        let Some((value, protect)) = f.values.get(key) else { continue };
        if STANDARD.contains(&key.as_str()) || used.contains(&key.as_str()) {
            continue;
        }
        if key == "URL" || key.starts_with("KP2A_URL") {
            continue;
        }
        let Some(v) = exact(Some(value), key, index, warnings) else { continue };
        if custom.len() >= MAX_LIST {
            warnings.push(Warning::item(index, Some(title.as_str()), WarningKind::TooManyFields));
            break;
        }
        let kind = if *protect || key == "otp" { FieldType::Hidden } else { FieldType::Text };
        custom.push(CustomField {
            name: SecretText::new(key.as_str()),
            field_type: kind,
            value: SecretText::new(v),
            extra: Extra::new(),
        });
    }
    // Main URL plus KeePassXC/Keepass2Android additional URLs.
    for key in std::iter::once("URL").chain(f.order.iter().map(String::as_str).filter(|k| k.starts_with("KP2A_URL"))) {
        if let Some(u) = clean(raw(key), "URL", index, warnings)
            && urls.len() < MAX_LIST
        {
            urls.push(UrlEntry { url: SecretText::new(u), match_mode: None, extra: Extra::new() });
        }
    }
    if entry.child("Binary").is_some() {
        w.attachments += 1;
    }
    let current = password.clone();
    let mut history: Vec<(i64, SecretText)> = Vec::new();
    if let Some(h) = entry.child("History") {
        for old in h.children("Entry") {
            let of = entry_fields(old)?;
            let Some(pw) = of.values.get("Password").map(|(v, _)| v.as_str()).filter(|p| !p.is_empty()) else {
                continue;
            };
            if current.as_deref() == Some(pw) || history.iter().any(|(_, p)| p.expose() == pw) {
                continue;
            }
            let when =
                old.child("Times").and_then(|t| t.text_of("LastModificationTime")).and_then(keepass_time).unwrap_or(0);
            history.push((when, SecretText::new(pw)));
        }
    }
    history.sort_by_key(|h| core::cmp::Reverse(h.0));
    history.truncate(MAX_PASSWORD_HISTORY);

    let is_note = username.is_none() && password.is_none() && urls.is_empty() && totp.is_none();
    let (kind, body) = if is_note {
        (ItemKind::Note, KindBody::Note(Note { body: SecretText::new(notes.unwrap_or_default()), extra: Extra::new() }))
    } else {
        (
            ItemKind::Login,
            KindBody::Login(Login {
                username: username.map(SecretText::new),
                password: password.map(SecretText::new),
                urls,
                totp,
                notes: notes.map(SecretText::new),
                password_history: history,
                ..Login::default()
            }),
        )
    };
    let data = ItemData {
        title: Some(SecretText::new(title)),
        body: Some(body),
        custom_fields: custom,
        tags: tag.map(|t| vec![SecretText::new(t)]).unwrap_or_default(),
        favourite: None,
    };
    w.out.items.push(NewItem { kind, data });
    Ok(())
}

fn walk_group(w: &mut Walk<'_>, group: &Node, path: &[String], depth: usize) -> Result<(), ImportError> {
    if depth > MAX_DEPTH {
        return Err(malformed("groups are nested too deeply"));
    }
    if w.recycle_bin.is_some() && group.text_of("UUID").map(str::trim) == w.recycle_bin.as_deref() {
        w.skipped_recycled += count_entries(group);
        return Ok(());
    }
    let tag = (!path.is_empty()).then(|| path.join("/"));
    for e in group.children("Entry") {
        if w.out.items.len() >= crate::MAX_ITEMS {
            return Err(ImportError::TooManyItems);
        }
        convert_entry(w, e, tag.as_deref())?;
    }
    for g in group.children("Group") {
        let name = g.text_of("Name").map(str::trim).filter(|n| !n.is_empty()).unwrap_or("Group");
        let mut p = path.to_vec();
        p.push(name.chars().take(64).collect());
        walk_group(w, g, &p, depth + 1)?;
    }
    Ok(())
}

fn count_entries(g: &Node) -> usize {
    g.children("Entry").count() + g.children("Group").map(count_entries).sum::<usize>()
}

pub(crate) fn import_xml(bytes: &[u8]) -> Result<Imported, ImportError> {
    let text = core::str::from_utf8(bytes).map_err(|_| malformed("the XML is not UTF-8"))?;
    let doc = parse_xml(text)?;
    let file = doc.child("KeePassFile").ok_or_else(|| malformed("not a KeePass XML file"))?;
    let root = file.child("Root").ok_or_else(|| malformed("no Root element"))?;
    let meta = file.child("Meta");
    let recycle_bin = meta
        .filter(|m| m.text_of("RecycleBinEnabled").is_none_or(is_true))
        .and_then(|m| m.text_of("RecycleBinUUID"))
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty() && u != "AAAAAAAAAAAAAAAAAAAAAA==");
    let mut out = Imported::default();
    let mut w = Walk { out: &mut out, recycle_bin, skipped_recycled: 0, attachments: 0 };
    // The top-level group is the database itself; its name is not a tag.
    for top in root.children("Group") {
        walk_group(&mut w, top, &[], 0)?;
    }
    let (recycled, attachments) = (w.skipped_recycled, w.attachments);
    if recycled > 0 {
        out.warnings.push(Warning::file(WarningKind::KeepassRecycleBinSkipped { count: recycled }));
    }
    if attachments > 0 {
        out.warnings.push(Warning::file(WarningKind::AttachmentsSkipped { count: attachments }));
    }
    Ok(out)
}

/// KeePassXC CSV: `"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"`.
pub(crate) fn import_xc_csv(bytes: &[u8]) -> Result<Imported, ImportError> {
    let t = Table::parse(bytes)?;
    t.require(&["group", "title", "username", "password", "url", "notes"])?;
    let (cg, ct, cu, cp, curl, cn, cto) = (
        t.col("group"),
        t.col("title"),
        t.col("username"),
        t.col("password"),
        t.col("url"),
        t.col("notes"),
        t.col("totp"),
    );
    let mut out = Imported::default();
    for (i, r) in t.rows.iter().enumerate() {
        let w = &mut out.warnings;
        let title = clean(get(r, ct), "title", i, w).unwrap_or_else(|| "Untitled".into());
        let user = clean(get(r, cu), "user name", i, w);
        let pw = exact(get(r, cp), "password", i, w);
        let url = clean(get(r, curl), "URL", i, w);
        let notes = exact(get(r, cn), "notes", i, w);
        let mut custom = Vec::new();
        let totp = match clean(get(r, cto), "TOTP", i, w) {
            Some(v) => {
                let p = crate::totp(&v, &title, i, w);
                if p.is_none() {
                    custom.push(CustomField {
                        name: SecretText::new("TOTP"),
                        field_type: FieldType::Hidden,
                        value: SecretText::new(v),
                        extra: Extra::new(),
                    });
                }
                p
            }
            None => None,
        };
        // "Root/Work/Servers" → "Work/Servers"; the first part is the database.
        let tag = get(r, cg)
            .and_then(|g| g.split_once('/'))
            .map(|(_, rest)| rest.trim().to_owned())
            .filter(|g| !g.is_empty() && g.len() <= 256);
        if tag.as_deref().is_some_and(|g| g == "Recycle Bin" || g.starts_with("Recycle Bin/")) {
            w.push(Warning::row(i, WarningKind::InKeepassXcRecycleBin));
            continue;
        }
        let is_note = user.is_none() && pw.is_none() && url.is_none() && totp.is_none();
        let (kind, body) = if is_note {
            (
                ItemKind::Note,
                KindBody::Note(Note { body: SecretText::new(notes.unwrap_or_default()), extra: Extra::new() }),
            )
        } else {
            (
                ItemKind::Login,
                KindBody::Login(Login {
                    username: user.map(SecretText::new),
                    password: pw.map(SecretText::new),
                    urls: url
                        .into_iter()
                        .map(|u| UrlEntry { url: SecretText::new(u), match_mode: None, extra: Extra::new() })
                        .collect(),
                    totp,
                    notes: notes.map(SecretText::new),
                    ..Login::default()
                }),
            )
        };
        out.items.push(NewItem {
            kind,
            data: ItemData {
                title: Some(SecretText::new(title)),
                body: Some(body),
                custom_fields: custom,
                tags: tag.map(|t| vec![SecretText::new(t)]).unwrap_or_default(),
                favourite: None,
            },
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>cmVjeWNsZWJpbnV1aWQxMg==</RecycleBinUUID></Meta>
  <Root>
    <Group><UUID>cm9vdHJvb3Ryb290cm9vdA==</UUID><Name>Database</Name>
      <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>GitHub &amp; Co</Value></String>
        <String><Key>UserName</Key><Value>alice</Value></String>
        <String><Key>Password</Key><Value ProtectInMemory="True">new&lt;pw&#x21;</Value></String>
        <String><Key>URL</Key><Value>https://github.com</Value></String>
        <String><Key>KP2A_URL_1</Key><Value>https://gist.github.com</Value></String>
        <String><Key>Notes</Key><Value><![CDATA[line1
line2]]></Value></String>
        <String><Key>otp</Key><Value ProtectInMemory="True">otpauth://totp/GH:alice?secret=JBSWY3DPEHPK3PXP</Value></String>
        <String><Key>Recovery</Key><Value ProtectInMemory="True">abcd-efgh</Value></String>
        <String><Key>Comment</Key><Value>plain</Value></String>
        <Binary><Key>file.txt</Key><Value Ref="0"/></Binary>
        <History>
          <Entry><String><Key>Password</Key><Value>old1</Value></String><Times><LastModificationTime>2023-11-14T22:13:20Z</LastModificationTime></Times></Entry>
          <Entry><String><Key>Password</Key><Value>new&lt;pw!</Value></String></Entry>
        </History>
      </Entry>
      <Group><UUID>d29ya3dvcmt3b3Jrd29yaw==</UUID><Name>Work</Name>
        <Group><UUID>c2VydmVyc3NlcnZlcnNzZQ==</UUID><Name>Servers</Name>
          <Entry><String><Key>Title</Key><Value>Box</Value></String>
            <String><Key>UserName</Key><Value>root</Value></String>
            <String><Key>Password</Key><Value>r00t</Value></String>
            <String><Key>TimeOtp-Secret-Base32</Key><Value>JBSWY3DPEHPK3PXP</Value></String>
            <String><Key>TimeOtp-Algorithm</Key><Value>HMAC-SHA-256</Value></String>
            <String><Key>TimeOtp-Length</Key><Value>8</Value></String>
          </Entry>
        </Group>
        <Entry><String><Key>Title</Key><Value>Wifi notes</Value></String><String><Key>Notes</Key><Value>guest pass</Value></String></Entry>
      </Group>
      <Group><UUID>cmVjeWNsZWJpbnV1aWQxMg==</UUID><Name>Recycle Bin</Name>
        <Entry><String><Key>Title</Key><Value>Deleted</Value></String><String><Key>Password</Key><Value>x</Value></String></Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#;

    fn login(i: &NewItem) -> &Login {
        match &i.data.body {
            Some(KindBody::Login(l)) => l,
            _ => panic!("not a login"),
        }
    }

    #[test]
    fn imports_keepass_xml() {
        let r = import_xml(XML.as_bytes()).unwrap();
        assert_eq!(r.items.len(), 3, "{:?}", r.warnings);
        let gh = &r.items[0];
        assert_eq!(gh.data.title.as_ref().unwrap().expose(), "GitHub & Co");
        let l = login(gh);
        assert_eq!(l.password.as_ref().unwrap().expose(), "new<pw!");
        assert_eq!(l.urls.len(), 2);
        assert!(l.totp.is_some());
        assert_eq!(l.notes.as_ref().unwrap().expose(), "line1\nline2");
        assert_eq!(l.password_history, vec![(1_700_000_000, SecretText::new("old1"))]);
        assert!(gh.data.tags.is_empty(), "the database group is not a tag");
        let kinds: Vec<FieldType> = gh.data.custom_fields.iter().map(|c| c.field_type).collect();
        assert_eq!(kinds, vec![FieldType::Hidden, FieldType::Text]);

        let wifi = &r.items[1];
        assert_eq!(wifi.kind, ItemKind::Note);
        assert_eq!(wifi.data.tags, vec![SecretText::new("Work")]);

        let bx = &r.items[2];
        assert_eq!(bx.data.tags, vec![SecretText::new("Work/Servers")]);
        let t = login(bx).totp.as_ref().unwrap();
        assert_eq!((t.digits, t.algorithm), (Some(8), Some(umay_vault::model::TotpAlgorithm::Sha256)));
        assert!(bx.data.custom_fields.is_empty(), "TimeOtp fields are consumed");

        let w: Vec<String> = r.warnings.iter().map(ToString::to_string).collect();
        assert!(w.iter().any(|x| x.contains("recycle bin")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("attachments")), "{w:?}");
    }

    #[test]
    fn hostile_xml_is_refused() {
        let billion_laughs = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><KeePassFile><Root>&lol2;</Root></KeePassFile>"#;
        assert!(
            matches!(import_xml(billion_laughs.as_bytes()), Err(ImportError::Malformed(m)) if m.contains("DOCTYPE"))
        );
        let xxe =
            r#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><KeePassFile><Root>&e;</Root></KeePassFile>"#;
        assert!(import_xml(xxe.as_bytes()).is_err());
        let unknown = "<KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>&e;</Value></String></Entry></Group></Root></KeePassFile>";
        assert!(import_xml(unknown.as_bytes()).is_err());
        let deep = format!(
            "<KeePassFile><Root>{}{}</Root></KeePassFile>",
            "<Group>".repeat(10_000),
            "</Group>".repeat(10_000)
        );
        assert!(import_xml(deep.as_bytes()).is_err());
        assert!(import_xml(b"<KeePassFile><Root>").is_err());
        assert!(import_xml(b"<a></b>").is_err());
        let encrypted = "<KeePassFile><Root><Group><Entry><String><Key>Password</Key><Value Protected=\"True\">c2VjcmV0</Value></String></Entry></Group></Root></KeePassFile>";
        assert!(matches!(import_xml(encrypted.as_bytes()), Err(ImportError::Malformed(m)) if m.contains("encrypted")));
    }

    #[test]
    fn kdbx4_binary_times() {
        // 2023-11-14T22:13:20Z = 63_835_596_800 s since 0001-01-01.
        let b64 = "AOjl3A4AAAA="; // computed independently with Python (struct + base64)
        assert_eq!(decode_base64(b64).unwrap(), 63_835_596_800u64.to_le_bytes());
        assert_eq!(keepass_time(b64), Some(1_700_000_000));
    }

    #[test]
    fn imports_keepassxc_csv() {
        let csv = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
                   \"Root/Work\",\"Mail\",\"me\",\"pw\",\"https://mail.example\",\"\",\"otpauth://totp/M:me?secret=JBSWY3DPEHPK3PXP\",\"0\",\"\",\"\"\n\
                   \"Root\",\"Note only\",\"\",\"\",\"\",\"text\",\"\",\"0\",\"\",\"\"\n\
                   \"Root/Recycle Bin\",\"Gone\",\"u\",\"p\",\"\",\"\",\"\",\"0\",\"\",\"\"\n";
        let r = import_xc_csv(csv.as_bytes()).unwrap();
        assert_eq!(r.items.len(), 2, "{:?}", r.warnings);
        assert_eq!(r.items[0].data.tags, vec![SecretText::new("Work")]);
        assert!(login(&r.items[0]).totp.is_some());
        assert_eq!(r.items[1].kind, ItemKind::Note);
        assert!(r.warnings.iter().any(|w| w.to_string().contains("recycle bin")));
    }
}
