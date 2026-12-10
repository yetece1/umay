//! Identity field names shared by the CLI and the desktop app.

use umay_vault::model::IdentityField;

/// Identity fields by the name the CLI's `--field` takes, in display order.
/// `Notes` is not listed: both front ends handle it separately.
pub const FIELDS: [(&str, IdentityField); 11] = [
    ("given", IdentityField::GivenName),
    ("family", IdentityField::FamilyName),
    ("full", IdentityField::FullName),
    ("email", IdentityField::Email),
    ("phone", IdentityField::Phone),
    ("address", IdentityField::AddressLine),
    ("city", IdentityField::City),
    ("postal", IdentityField::PostalCode),
    ("region", IdentityField::Region),
    ("country", IdentityField::Country),
    ("birth", IdentityField::DateOfBirth),
];

/// The identity field called `name` (not `notes`).
#[must_use]
pub fn field(name: &str) -> Option<IdentityField> {
    FIELDS.iter().find(|(n, _)| *n == name).map(|&(_, f)| f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_exclude_notes() {
        for (i, (a, fa)) in FIELDS.iter().enumerate() {
            assert_ne!(*fa, IdentityField::Notes);
            for (b, fb) in &FIELDS[i + 1..] {
                assert!(a != b && fa != fb, "{a}");
            }
        }
        assert_eq!(field("email"), Some(IdentityField::Email));
        assert_eq!(field("notes"), None);
    }
}
