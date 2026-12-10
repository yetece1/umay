//! Bounded CSV reading and writing helpers.

use csv::{ReaderBuilder, StringRecord};

use crate::{CsvRisk, ImportError, MAX_ITEMS};

/// Header names, lower-cased and unquoted, from a first line (detection only).
pub(crate) fn header_fields(line: &str) -> Vec<String> {
    line.split(',').map(|f| f.trim().trim_matches('"').trim().to_ascii_lowercase()).collect()
}

/// A parsed CSV file with a header row.
pub(crate) struct Table {
    headers: Vec<String>,
    pub(crate) rows: Vec<StringRecord>,
}

impl Table {
    /// Parses `bytes` (already size-limited by the caller).
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, ImportError> {
        let mut r = ReaderBuilder::new().has_headers(true).flexible(true).from_reader(bytes);
        let headers = r
            .headers()
            .map_err(|_| ImportError::Malformed("unreadable CSV header".into()))?
            .iter()
            .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
            .collect();
        let mut rows = Vec::new();
        for (i, rec) in r.records().enumerate() {
            if i >= MAX_ITEMS {
                return Err(ImportError::TooManyItems);
            }
            let rec = rec.map_err(|e| {
                let line = e.position().map_or(0, csv::Position::line);
                ImportError::Malformed(format!("CSV error near line {line}"))
            })?;
            // Skip blank lines.
            if rec.iter().all(|f| f.trim().is_empty()) {
                continue;
            }
            rows.push(rec);
        }
        Ok(Self { headers, rows })
    }

    /// Column index of `name` (lower case).
    pub(crate) fn col(&self, name: &str) -> Option<usize> {
        self.headers.iter().position(|h| h == name)
    }

    /// Requires all `names` to be present.
    pub(crate) fn require(&self, names: &[&str]) -> Result<(), ImportError> {
        for n in names {
            if self.col(n).is_none() {
                return Err(ImportError::Malformed(format!("missing CSV column \"{n}\"")));
            }
        }
        Ok(())
    }
}

/// Field `col` of `rec`, if the column exists and the row has it.
pub(crate) fn get(rec: &StringRecord, col: Option<usize>) -> Option<&str> {
    rec.get(col?)
}

/// Whether a spreadsheet might treat the cell as a formula (OWASP CSV injection).
pub(crate) fn formula_like(cell: &str) -> bool {
    cell.starts_with(['=', '+', '-', '@', '\t', '\r'])
}

/// Writes rows as CSV and counts formula-like cells.
pub(crate) fn write(header: &[&str], rows: &[Vec<String>]) -> Result<(Vec<u8>, CsvRisk), csv::Error> {
    let mut w = csv::WriterBuilder::new().from_writer(Vec::new());
    w.write_record(header)?;
    let mut risk = CsvRisk::default();
    for r in rows {
        risk.formula_like_cells += r.iter().filter(|c| formula_like(c)).count();
        w.write_record(r)?;
    }
    let bytes = w.into_inner().map_err(|e| csv::Error::from(e.into_error()))?;
    Ok((bytes, risk))
}
