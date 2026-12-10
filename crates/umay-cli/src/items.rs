//! Item commands.

use umay_agent::proto::{Summary, WriteOp};
use umay_app::identity::FIELDS as IDENTITY_FIELDS;
use umay_vault::local::hex;
use umay_vault::model::{
    Card, IdentityField, Item, ItemData, ItemId, ItemKind, ItemState, KindBody, Login, Note, SecretText, UrlEntry,
};

use crate::cli::{AddArgs, EditArgs, FieldArgs, Kind, ListArgs};
use crate::ctx::{Ctx, note};
use crate::error::{CliError, Result, exit};
use crate::out::Out;

const MASK: &str = "********";

fn short_id(id: ItemId) -> String {
    hex(&id.0)[..8].to_owned()
}

fn kind_name(k: ItemKind) -> &'static str {
    match k {
        ItemKind::Login => "login",
        ItemKind::Note => "note",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
        ItemKind::Totp => "totp",
    }
}

fn to_kind(k: Kind) -> ItemKind {
    match k {
        Kind::Login => ItemKind::Login,
        Kind::Note => ItemKind::Note,
        Kind::Card => ItemKind::Card,
        Kind::Identity => ItemKind::Identity,
        Kind::Totp => ItemKind::Totp,
    }
}

fn title(item: &Item) -> &str {
    item.data.title.as_ref().map_or("(untitled)", SecretText::expose)
}

fn st(s: &str) -> SecretText {
    SecretText::new(s)
}

/// Empty answer = field not set.
fn opt(s: &str) -> Option<SecretText> {
    if s.is_empty() { None } else { Some(st(s)) }
}

fn parse_expiry(s: &str) -> Result<(u8, u64)> {
    let bad = || CliError::with_code(exit::USAGE, "--expiry must look like MM/YYYY");
    let (m, y) = s.split_once('/').ok_or_else(bad)?;
    let m: u8 = m.trim().parse().map_err(|_| bad())?;
    let y: u64 = y.trim().parse().map_err(|_| bad())?;
    if !(1..=12).contains(&m) || !(2000..=9999).contains(&y) {
        return Err(bad());
    }
    Ok((m, y))
}

/// Finds an item by id prefix (at least 4 hex digits) or exact title
/// (case-insensitive). Tombstones are never matched.
fn check_flags(kind: ItemKind, f: &FieldArgs) -> Result<()> {
    let login_only = f.username.is_some() || !f.url.is_empty() || f.password || f.generate;
    let card_only = f.cardholder.is_some() || f.expiry.is_some() || f.card_secrets;
    let note_only = f.body;
    let identity_only = !f.identity.is_empty();
    let totp = f.totp || f.clear_totp;
    let wrong = match kind {
        ItemKind::Login => card_only || note_only || identity_only,
        ItemKind::Note => login_only || card_only || identity_only || totp || f.notes,
        ItemKind::Card => login_only || note_only || identity_only || totp,
        ItemKind::Identity => login_only || card_only || note_only || totp,
        ItemKind::Totp => login_only || card_only || note_only || identity_only || f.clear_totp,
    };
    if wrong {
        return Err(CliError::with_code(
            exit::USAGE,
            format!("some of the given options do not apply to a {} item", kind_name(kind)),
        ));
    }
    Ok(())
}

/// Login part of [`apply_fields`].
fn apply_login(ctx: &mut Ctx, l: &mut Login, f: &FieldArgs, clear_urls: bool) -> Result<bool> {
    let mut changed = false;
    if let Some(u) = &f.username {
        l.username = opt(u);
        changed = true;
    }
    if clear_urls {
        l.urls.clear();
        changed = true;
    }
    for u in &f.url {
        l.urls.push(UrlEntry { url: st(u), match_mode: None, extra: umay_vault::model::Extra::new() });
        changed = true;
    }
    if f.password {
        let pw = ctx.prompt.secret("Password (empty for none)")?;
        if !pw.is_empty() {
            crate::generator::warn_if_weak(&pw, l.username.as_ref().map(SecretText::expose));
        }
        l.password = opt(&pw);
        changed = true;
    }
    if f.generate {
        let g = umay_gen::generate_password(&umay_gen::PasswordSpec::default())
            .map_err(|e| CliError::new(e.to_string()))?;
        l.password = Some(st(&g.value));
        note(&format!("generated a password ({:.0} bits); show it with `umay get`", g.entropy_bits));
        changed = true;
    }
    if f.notes {
        l.notes = opt(&ctx.prompt.secret("Notes (one line, empty for none)")?);
        changed = true;
    }
    if f.clear_totp {
        l.totp = None;
        changed = true;
    }
    if f.totp {
        l.totp = Some(crate::totp::ask(ctx)?);
        changed = true;
    }
    Ok(changed)
}

/// Applies the field options to `body`. Returns whether anything changed.
fn apply_fields(ctx: &mut Ctx, body: &mut KindBody, f: &FieldArgs, clear_urls: bool) -> Result<bool> {
    let mut changed = false;
    match body {
        KindBody::Login(l) => changed |= apply_login(ctx, l, f, clear_urls)?,
        KindBody::Note(n) => {
            if f.body {
                n.body = st(&ctx.prompt.secret("Note (one line)")?);
                changed = true;
            }
        }
        KindBody::Card(c) => {
            if let Some(h) = &f.cardholder {
                c.cardholder = opt(h);
                changed = true;
            }
            if let Some(e) = &f.expiry {
                let (m, y) = parse_expiry(e)?;
                c.expiry_month = Some(m);
                c.expiry_year = Some(y);
                changed = true;
            }
            if f.card_secrets {
                c.number = opt(&ctx.prompt.secret("Card number (empty for none)")?);
                c.cvv = opt(&ctx.prompt.secret("CVV (empty for none)")?);
                c.pin = opt(&ctx.prompt.secret("PIN (empty for none)")?);
                changed = true;
            }
            if f.notes {
                c.notes = opt(&ctx.prompt.secret("Notes (one line, empty for none)")?);
                changed = true;
            }
        }
        KindBody::Identity(i) => {
            for kv in &f.identity {
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| CliError::with_code(exit::USAGE, "--field must look like NAME=VALUE"))?;
                let field = IDENTITY_FIELDS.iter().find(|(n, _)| *n == k.trim()).map(|(_, f)| *f).ok_or_else(|| {
                    let names: Vec<&str> = IDENTITY_FIELDS.iter().map(|(n, _)| *n).collect();
                    CliError::with_code(
                        exit::USAGE,
                        format!("unknown identity field \"{k}\"; use one of {}", names.join(", ")),
                    )
                })?;
                i.set(field, opt(v));
                changed = true;
            }
            if f.notes {
                i.set(IdentityField::Notes, opt(&ctx.prompt.secret("Notes (one line, empty for none)")?));
                changed = true;
            }
        }
        KindBody::Totp(t) => {
            if f.totp {
                t.params = crate::totp::ask(ctx)?;
                changed = true;
            }
            if f.notes {
                t.notes = opt(&ctx.prompt.secret("Notes (one line, empty for none)")?);
                changed = true;
            }
        }
    }
    Ok(changed)
}

fn apply_common(data: &mut ItemData, f: &FieldArgs, clear_tags: bool) -> bool {
    let mut changed = false;
    if clear_tags {
        data.tags.clear();
        changed = true;
    }
    for t in &f.tag {
        if !data.tags.iter().any(|x| x.expose() == t) {
            data.tags.push(st(t));
        }
        changed = true;
    }
    if let Some(fav) = f.favourite {
        data.favourite = Some(fav);
        changed = true;
    }
    changed
}

/// `umay add`.
pub fn add(ctx: &mut Ctx, out: &mut Out, args: &AddArgs) -> Result<()> {
    let kind = to_kind(args.kind);
    check_flags(kind, &args.fields)?;
    let given_title = args.title.as_deref().map(str::trim).filter(|t| !t.is_empty());
    if given_title.is_none() && kind != ItemKind::Totp {
        return Err(CliError::with_code(exit::USAGE, "a title is required (--title)"));
    }
    let mut s = ctx.open_session()?;
    let mut fields = args.fields.clone();
    let mut body = match kind {
        ItemKind::Login => KindBody::Login(Login::default()),
        ItemKind::Note => KindBody::Note(Note::default()),
        ItemKind::Card => KindBody::Card(Card::default()),
        ItemKind::Identity => KindBody::Identity(umay_vault::model::Identity::default()),
        ItemKind::Totp => {
            // A TOTP item always needs its secret; ask once, here.
            fields.totp = false;
            let params = crate::totp::ask(ctx)?;
            KindBody::Totp(umay_vault::model::TotpItem { params, notes: None, extra: umay_vault::model::Extra::new() })
        }
    };
    // A note always needs its body.
    fields.body |= kind == ItemKind::Note;
    apply_fields(ctx, &mut body, &fields, false)?;
    let title = match (given_title, &body) {
        (Some(t), _) => t.to_owned(),
        (None, KindBody::Totp(t)) => t
            .params
            .issuer
            .as_ref()
            .or(t.params.account.as_ref())
            .map(|s| s.expose().to_owned())
            .ok_or_else(|| CliError::with_code(exit::USAGE, "the TOTP secret names no issuer; pass --title"))?,
        (None, _) => return Err(CliError::with_code(exit::USAGE, "a title is required (--title)")),
    };
    let mut data = ItemData { title: Some(st(&title)), body: Some(body), ..ItemData::default() };
    apply_common(&mut data, &args.fields, false);
    let r = s.write(vec![WriteOp::Create { kind, data, skip_duplicate: false }])?;
    let id = r.ids.first().copied().ok_or_else(|| CliError::new("the item was not created"))?;
    out.line(&short_id(id))?;
    Ok(())
}

/// `umay edit`.
pub fn edit(ctx: &mut Ctx, args: &EditArgs) -> Result<()> {
    let mut s = ctx.open_session()?;
    let id = s.resolve(&args.item, false)?;
    let (item, base_revision) = s.get(id)?;
    check_flags(item.kind, &args.fields)?;
    let mut data = item.data.clone();
    let mut changed = false;
    if let Some(t) = &args.title {
        if t.trim().is_empty() {
            return Err(CliError::with_code(exit::USAGE, "the title must not be empty"));
        }
        data.title = Some(st(t.trim()));
        changed = true;
    }
    if let Some(body) = &mut data.body {
        changed |= apply_fields(ctx, body, &args.fields, args.clear_urls)?;
    } else if args.clear_urls {
        return Err(CliError::with_code(exit::USAGE, "--clear-urls does not apply to this item"));
    }
    changed |= apply_common(&mut data, &args.fields, args.clear_tags);
    if !changed {
        return Err(CliError::with_code(exit::USAGE, "nothing to change; see `umay edit --help`"));
    }
    s.write(vec![WriteOp::Update { id, base_revision, kind: item.kind, data }])?;
    note(&format!("updated {}", short_id(id)));
    Ok(())
}

fn print_rows(out: &mut Out, rows: &[Summary]) -> Result<()> {
    for r in rows {
        let fav = if r.favourite { "★" } else { " " };
        out.line(&format!(
            "{} {fav} {:<8} {:<32} {}",
            short_id(r.id),
            kind_name(r.kind),
            r.title.as_str(),
            r.subtitle.as_str()
        ))?;
    }
    Ok(())
}

/// `umay list`.
pub fn list(ctx: &mut Ctx, out: &mut Out, args: &ListArgs) -> Result<()> {
    let mut s = ctx.open_session()?;
    let want = if args.trash { ItemState::Trashed } else { ItemState::Active };
    print_rows(out, &s.list(want, args.kind.map(to_kind))?)
}

/// `umay search`.
pub fn search(ctx: &mut Ctx, out: &mut Out, query: &str) -> Result<()> {
    let mut s = ctx.open_session()?;
    let rows = s.search(query)?;
    if rows.is_empty() {
        return Err(CliError::with_code(exit::NOT_FOUND, "no matches"));
    }
    print_rows(out, &rows)
}

fn field(out: &mut Out, name: &str, v: Option<&SecretText>, secret: bool, reveal: bool) -> Result<()> {
    let Some(v) = v else { return Ok(()) };
    let shown = if secret && !reveal { MASK } else { v.expose() };
    out.line(&format!("{name:<14} {shown}"))
}

/// `umay show`.
pub fn show(ctx: &mut Ctx, out: &mut Out, sel: &str, reveal: bool) -> Result<()> {
    let mut s = ctx.open_session()?;
    let id = s.resolve(sel, true)?;
    let (item, _) = s.get(id)?;
    let i = &item;
    if reveal && crate::totp::params_of(i).is_some() {
        crate::totp::warn_clock(s.info()?.latest_change);
    }
    out.line(&format!("{:<14} {}", "Title", title(i)))?;
    out.line(&format!("{:<14} {} ({})", "Id", hex(&id.0), kind_name(i.kind)))?;
    if i.state == ItemState::Trashed {
        out.line(&format!("{:<14} in trash", "State"))?;
    }
    match &i.data.body {
        Some(KindBody::Login(l)) => {
            field(out, "Username", l.username.as_ref(), false, reveal)?;
            field(out, "Password", l.password.as_ref(), true, reveal)?;
            for u in &l.urls {
                field(out, "URL", Some(&u.url), false, reveal)?;
            }
            if let Some(p) = &l.totp {
                crate::totp::show(out, p, reveal)?;
            }
            field(out, "Notes", l.notes.as_ref(), false, reveal)?;
            if !l.password_history.is_empty() {
                out.line(&format!("{:<14} {} earlier passwords", "History", l.password_history.len()))?;
            }
        }
        Some(KindBody::Note(n)) => field(out, "Note", Some(&n.body), false, reveal)?,
        Some(KindBody::Card(c)) => {
            field(out, "Cardholder", c.cardholder.as_ref(), false, reveal)?;
            match &c.number {
                Some(n) if !reveal => out.line(&format!("{:<14} {}", "Number", umay_agent::ops::last4(n.expose())))?,
                n => field(out, "Number", n.as_ref(), true, reveal)?,
            }
            if let (Some(m), Some(y)) = (c.expiry_month, c.expiry_year) {
                out.line(&format!("{:<14} {m:02}/{y}", "Expiry"))?;
            }
            field(out, "CVV", c.cvv.as_ref(), true, reveal)?;
            field(out, "PIN", c.pin.as_ref(), true, reveal)?;
            field(out, "Notes", c.notes.as_ref(), false, reveal)?;
        }
        Some(KindBody::Identity(idn)) => {
            for (name, f) in IDENTITY_FIELDS {
                field(out, name, idn.get(f), false, reveal)?;
            }
            field(out, "notes", idn.get(IdentityField::Notes), false, reveal)?;
        }
        Some(KindBody::Totp(t)) => {
            crate::totp::show(out, &t.params, reveal)?;
            field(out, "Notes", t.notes.as_ref(), false, reveal)?;
        }
        None => {}
    }
    for c in &i.data.custom_fields {
        let secret = c.field_type == umay_vault::model::FieldType::Hidden;
        field(out, c.name.expose(), Some(&c.value), secret, reveal)?;
    }
    if !i.data.tags.is_empty() {
        let tags: Vec<&str> = i.data.tags.iter().map(SecretText::expose).collect();
        out.line(&format!("{:<14} {}", "Tags", tags.join(", ")))?;
    }
    out.line(&format!("{:<14} {}", "Created", crate::time::format_utc(i.created_at)))?;
    out.line(&format!("{:<14} {}", "Modified", crate::time::format_utc(i.modified_at)))?;
    Ok(())
}

/// `umay get`: one raw field value on stdout.
pub fn get(ctx: &mut Ctx, out: &mut Out, sel: &str, name: Option<&str>, copy: crate::cli::CopyArgs) -> Result<()> {
    let mut s = ctx.open_session()?;
    let id = s.resolve(sel, false)?;
    let (item, _) = s.get(id)?;
    let i = &item;
    let info = s.info()?;
    let name = name.map(str::to_lowercase);
    let name = name.as_deref().unwrap_or(match i.kind {
        ItemKind::Note => "body",
        ItemKind::Card => "number",
        ItemKind::Totp => "totp",
        _ => "password",
    });
    if name == "totp" {
        let p = crate::totp::params_of(i)
            .ok_or_else(|| CliError::with_code(exit::NOT_FOUND, "the item has no TOTP secret"))?;
        crate::totp::warn_clock(info.latest_change);
        let (code, _) = crate::totp::code_now(p)?;
        return crate::clipboard::emit(out, &code, copy, Some(info.clipboard_clear_secs));
    }
    let value: Option<&SecretText> = match (name, &i.data.body) {
        ("title", _) => i.data.title.as_ref(),
        ("password", Some(KindBody::Login(l))) => l.password.as_ref(),
        ("username", Some(KindBody::Login(l))) => l.username.as_ref(),
        ("url", Some(KindBody::Login(l))) => l.urls.first().map(|u| &u.url),
        ("notes", Some(KindBody::Login(l))) => l.notes.as_ref(),
        ("body", Some(KindBody::Note(n))) => Some(&n.body),
        ("number", Some(KindBody::Card(c))) => c.number.as_ref(),
        ("cvv", Some(KindBody::Card(c))) => c.cvv.as_ref(),
        ("pin", Some(KindBody::Card(c))) => c.pin.as_ref(),
        ("cardholder", Some(KindBody::Card(c))) => c.cardholder.as_ref(),
        ("notes", Some(KindBody::Card(c))) => c.notes.as_ref(),
        ("notes", Some(KindBody::Identity(idn))) => idn.get(IdentityField::Notes),
        (n, Some(KindBody::Identity(idn))) if IDENTITY_FIELDS.iter().any(|(k, _)| *k == n) => {
            IDENTITY_FIELDS.iter().find(|(k, _)| *k == n).and_then(|(_, f)| idn.get(*f))
        }
        (n, _) => i.data.custom_fields.iter().find(|c| c.name.expose().to_lowercase() == n).map(|c| &c.value),
    };
    let v = value.ok_or_else(|| CliError::with_code(exit::NOT_FOUND, format!("the item has no field \"{name}\"")))?;
    crate::clipboard::emit(out, v.expose(), copy, Some(info.clipboard_clear_secs))
}

/// `umay trash` / `umay restore` / `umay rm`.
pub fn change_state(ctx: &mut Ctx, sel: &str, op: StateOp, yes: bool) -> Result<()> {
    let mut s = ctx.open_session()?;
    let id = s.resolve(sel, op != StateOp::Trash)?;
    let (item, _) = s.get(id)?;
    let t = title(&item).to_owned();
    let wop = match op {
        StateOp::Trash => WriteOp::Trash { id },
        StateOp::Restore => WriteOp::Restore { id },
        StateOp::Delete => {
            let ok = yes || ctx.prompt.confirm(&format!("Delete \"{t}\" permanently, with its history?"))?;
            if !ok {
                return Err(CliError::with_code(exit::REFUSED, "not deleted; pass --yes to delete without asking"));
            }
            WriteOp::Delete { id }
        }
    };
    s.write(vec![wop])?;
    let verb = match op {
        StateOp::Trash => "moved to trash",
        StateOp::Restore => "restored",
        StateOp::Delete => "deleted",
    };
    note(&format!("{verb}: {} {t}", short_id(id)));
    Ok(())
}

/// What [`change_state`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateOp {
    Trash,
    Restore,
    Delete,
}

/// `umay merge <file>`.
pub fn merge(ctx: &mut Ctx, file: &std::path::Path) -> Result<()> {
    let mut s = ctx.unlock()?;
    let bytes = umay_vault::store::read_file(file)
        .map_err(|e| CliError::new(format!("cannot read {}: {e}", file.display())))?;
    let r = s.vault.merge_file(&bytes, s.write_ctx(crate::ctx::now()))?;
    ctx.save(&mut s)?;
    note(&format!(
        "merged {}: {} taken from it, {} merged, {} kept as conflict copies",
        file.display(),
        r.taken_from_other,
        r.merged,
        r.conflict_copies.len()
    ));
    Ok(())
}
