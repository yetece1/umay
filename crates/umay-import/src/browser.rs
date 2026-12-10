//! Chrome / Chromium / Edge and Firefox password CSV exports.
//!
//! Chrome: `name,url,username,password[,note]`.
//! Firefox: `url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged`.

use umay_vault::model::{Extra, ItemData, ItemKind, KindBody, Login, SecretText, UrlEntry};

use crate::csvutil::{Table, get};
use crate::{ImportError, Imported, NewItem, Warning, WarningKind, clean, exact};

/// The host part of a URL, for a title: `https://user@www.example.com:8080/x` → `www.example.com`.
pub(crate) fn host_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host.starts_with('[') { host.split_inclusive(']').next()? } else { host.split(':').next()? };
    (!host.is_empty()).then_some(host)
}

fn login(
    title: String,
    url: Option<String>,
    user: Option<String>,
    pw: Option<String>,
    notes: Option<String>,
) -> NewItem {
    let urls =
        url.into_iter().map(|u| UrlEntry { url: SecretText::new(u), match_mode: None, extra: Extra::new() }).collect();
    let body = Login {
        username: user.map(SecretText::new),
        password: pw.map(SecretText::new),
        urls,
        notes: notes.map(SecretText::new),
        ..Login::default()
    };
    NewItem {
        kind: ItemKind::Login,
        data: ItemData {
            title: Some(SecretText::new(title)),
            body: Some(KindBody::Login(body)),
            ..ItemData::default()
        },
    }
}

fn rows(bytes: &[u8], required: &[&str]) -> Result<Table, ImportError> {
    let t = Table::parse(bytes)?;
    t.require(required)?;
    Ok(t)
}

pub(crate) fn import_chrome(bytes: &[u8]) -> Result<Imported, ImportError> {
    let t = rows(bytes, &["url", "username", "password"])?;
    let (cn, cu, cus, cp, cno) = (t.col("name"), t.col("url"), t.col("username"), t.col("password"), t.col("note"));
    let mut out = Imported::default();
    for (i, r) in t.rows.iter().enumerate() {
        let w = &mut out.warnings;
        let url = clean(get(r, cu), "URL", i, w);
        let user = clean(get(r, cus), "username", i, w);
        let pw = exact(get(r, cp), "password", i, w);
        let notes = exact(get(r, cno), "note", i, w);
        let title = clean(get(r, cn), "name", i, w)
            .or_else(|| url.as_deref().and_then(host_of).map(str::to_owned))
            .unwrap_or_else(|| "Imported login".into());
        if url.is_none() && user.is_none() && pw.is_none() {
            w.push(Warning::row(i, WarningKind::EmptyLogin));
            continue;
        }
        out.items.push(login(title, url, user, pw, notes));
    }
    Ok(out)
}

pub(crate) fn import_firefox(bytes: &[u8]) -> Result<Imported, ImportError> {
    let t = rows(bytes, &["url", "username", "password"])?;
    let (cu, cus, cp) = (t.col("url"), t.col("username"), t.col("password"));
    let mut out = Imported::default();
    for (i, r) in t.rows.iter().enumerate() {
        let w = &mut out.warnings;
        let url = clean(get(r, cu), "URL", i, w);
        let user = clean(get(r, cus), "username", i, w);
        let pw = exact(get(r, cp), "password", i, w);
        if url.is_none() && user.is_none() && pw.is_none() {
            w.push(Warning::row(i, WarningKind::EmptyLogin));
            continue;
        }
        let title = url.as_deref().and_then(host_of).map_or_else(|| "Imported login".into(), str::to_owned);
        out.items.push(login(title, url, user, pw, None));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login_of(i: &NewItem) -> &Login {
        match &i.data.body {
            Some(KindBody::Login(l)) => l,
            _ => panic!("not a login"),
        }
    }

    #[test]
    fn hosts() {
        assert_eq!(host_of("https://user:pw@www.example.com:8080/a?b#c"), Some("www.example.com"));
        assert_eq!(host_of("example.org"), Some("example.org"));
        assert_eq!(host_of("http://[::1]:80/"), Some("[::1]"));
        assert_eq!(host_of("https:///x"), None);
    }

    #[test]
    fn chrome() {
        let csv = "name,url,username,password,note\n\
                   GitHub,https://github.com/login,alice,\" p,w \"\"x\"\" \",two\nline\n\
                   ,https://example.com,bob,pw2,\n\
                   ,,,,\n";
        let r = import_chrome(csv.replace("two\nline", "\"two\nline\"").as_bytes()).unwrap();
        assert_eq!(r.items.len(), 2, "{:?}", r.warnings);
        let l = login_of(&r.items[0]);
        assert_eq!(r.items[0].data.title.as_ref().unwrap().expose(), "GitHub");
        assert_eq!(l.password.as_ref().unwrap().expose(), " p,w \"x\" ");
        assert_eq!(l.notes.as_ref().unwrap().expose(), "two\nline");
        assert_eq!(r.items[1].data.title.as_ref().unwrap().expose(), "example.com");
    }

    #[test]
    fn firefox() {
        let csv = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
                   \"https://accounts.example.com\",\"me@x.org\",\"s3cr3t\",,\"https://accounts.example.com\",\"{abc}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n";
        let r = import_firefox(csv.as_bytes()).unwrap();
        assert_eq!(r.items.len(), 1);
        assert_eq!(r.items[0].data.title.as_ref().unwrap().expose(), "accounts.example.com");
        assert_eq!(login_of(&r.items[0]).username.as_ref().unwrap().expose(), "me@x.org");
    }

    #[test]
    fn missing_columns() {
        assert!(matches!(import_chrome(b"a,b\n1,2\n"), Err(ImportError::Malformed(_))));
    }
}
