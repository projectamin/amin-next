//! Content document filter and deterministic XLSX writer.
//!
//! Rust port of `Amin::Content::Document`, `Amin::Content::Format::Registry`,
//! `Amin::Content::OOXML::Package` and `Amin::Content::XLSX::Writer`.
//!
//! The filter captures an `amin:document` subtree, feeds its grammar into the
//! format writer selected by the format registry, and when the document closes
//! builds and stores the artifact, emitting one `amin:result` plus one compact
//! `bc:object` reference. Render / prod / dryrun stay side-effect free; only
//! `Mode=run` writes `amin:out`, only under `amin:root`, and only when a zcap
//! scope was established by the Auth::ZCap filter.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};

use crate::util::{
    bctool_path, cmd_exists, default_slab, emit_amin, fwd_chars, fwd_end, fwd_start,
    log_error, log_info, run_tool,
};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, Registry, SharedScope, AMIN_NS};

/// The Bitcache object namespace (`bc:`).
pub const BC_NS: &str = "http://projectamin.org/ns/bc/";

/// Exit code for an unsupported content format.
pub const RC_CONTENT_FORMAT: i32 = -6201;
/// Exit code for a refused / unconfined output path or missing zcap scope.
pub const RC_CONTENT_DENIED: i32 = -6202;
/// Exit code for an output write failure.
pub const RC_CONTENT_IO: i32 = -6203;
/// Exit code for a document build or artifact-store failure.
pub const RC_CONTENT_BUILD: i32 = -6204;

const XLSX_MIME: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

// ── Format registry ────────────────────────────────────────────────────────

/// Canonicalize a content format id (`EXCEL` / `xlsm` → `xlsx`).
#[must_use]
pub fn canonical(format: &str) -> String {
    if format.is_empty() {
        return String::new();
    }
    let lower = format.to_lowercase();
    match lower.as_str() {
        "excel" | "xlsm" => "xlsx".to_string(),
        _ => lower,
    }
}

/// Alias for [`canonical`], matching the Perl `canonical($format)` helper.
#[must_use]
pub fn canonical_format(format: &str) -> String {
    canonical(format)
}

/// MIME type for a content format (`application/octet-stream` if unknown).
#[must_use]
pub fn mime_for(format: &str) -> &'static str {
    match canonical(format).as_str() {
        "xlsx" => XLSX_MIME,
        _ => "application/octet-stream",
    }
}

/// Whether a writer backend exists for `format`.
#[must_use]
pub fn supported(format: &str) -> bool {
    canonical(format) == "xlsx"
}

/// Metadata accepted by [`XlsxWriter`] at construction time.
#[derive(Debug, Clone, Default)]
pub struct XlsxMeta {
    /// Document title (defaults to `Amin Content` when `None`).
    pub title: Option<String>,
    /// Document author (defaults to `Amin` when `None`).
    pub author: Option<String>,
    /// Optional subject.
    pub subject: Option<String>,
    /// Optional keywords.
    pub keywords: Option<String>,
    /// Optional description.
    pub description: Option<String>,
}

/// Resolve a writer for `format`. The native XLSX backend is always available.
///
/// # Errors
/// Returns the registry's unsupported-format message when no writer matches.
pub fn writer_for(format: &str, meta: XlsxMeta) -> Result<XlsxWriter, String> {
    let f = canonical(format);
    if f.is_empty() {
        return Err(format!("unsupported content format '{format}'"));
    }
    if f == "xlsx" {
        return Ok(XlsxWriter::from_meta(meta));
    }
    Err(format!("unsupported content format '{format}'"))
}

// ── Deterministic OOXML package (ZIP) ──────────────────────────────────────

const DOS_TIME: u16 = 0x0000;
const DOS_DATE: u16 = 0x0021;
const UTF8_FLAG: u16 = 0x0800;

/// A deterministic OOXML package builder (ZIP container).
///
/// Parts are stored uncompressed (method 0) with a fixed DOS timestamp, the
/// UTF-8 name flag, CRC32, and a sorted central directory, so identical input
/// always produces byte-identical archives.
#[derive(Debug, Clone, Default)]
pub struct OoxmlPackage {
    parts: BTreeMap<String, Vec<u8>>,
}

impl OoxmlPackage {
    /// Create an empty package.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a part.
    ///
    /// # Errors
    /// Rejects an empty name or a name containing a NUL byte.
    pub fn add_part(&mut self, name: &str, bytes: impl AsRef<[u8]>) -> Result<(), String> {
        if name.is_empty() {
            return Err("package part name is empty".to_string());
        }
        if name.contains('\0') {
            return Err(format!("package part '{name}' contains a NUL byte"));
        }
        self.parts.insert(name.to_string(), bytes.as_ref().to_vec());
        Ok(())
    }

    /// Part names in deterministic (lexicographic) order.
    #[must_use]
    pub fn part_names(&self) -> Vec<String> {
        self.parts.keys().cloned().collect()
    }

    /// Build the ZIP archive bytes (raw-deflate level 9 when smaller, like
    /// the Perl `OOXML::Package` writer so artifact hashes match exactly).
    #[must_use]
    pub fn finish(&self) -> Vec<u8> {
        use std::io::Write as _;
        let mut body = Vec::new();
        let mut central = Vec::new();
        for (name, raw) in &self.parts {
            let name_bytes = name.as_bytes();
            let crc = crc32(raw);
            let (method, data): (u16, Vec<u8>) = {
                let mut enc = flate2::write::DeflateEncoder::new(
                    Vec::new(),
                    flate2::Compression::new(9),
                );
                match enc.write_all(raw).and_then(|()| enc.finish()) {
                    Ok(compressed) if compressed.len() < raw.len() => (8, compressed),
                    _ => (0, raw.clone()),
                }
            };
            let comp_size = u32::try_from(data.len()).unwrap_or(u32::MAX);
            let size = u32::try_from(raw.len()).unwrap_or(u32::MAX);
            let offset = u32::try_from(body.len()).unwrap_or(u32::MAX);

            // Local file header.
            body.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            body.extend_from_slice(&20u16.to_le_bytes()); // version needed
            body.extend_from_slice(&UTF8_FLAG.to_le_bytes());
            body.extend_from_slice(&method.to_le_bytes());
            body.extend_from_slice(&DOS_TIME.to_le_bytes());
            body.extend_from_slice(&DOS_DATE.to_le_bytes());
            body.extend_from_slice(&crc.to_le_bytes());
            body.extend_from_slice(&comp_size.to_le_bytes());
            body.extend_from_slice(&size.to_le_bytes()); // uncompressed size
            body.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes()); // extra length
            body.extend_from_slice(name_bytes);
            body.extend_from_slice(&data);

            // Central directory header.
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&UTF8_FLAG.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&DOS_TIME.to_le_bytes());
            central.extend_from_slice(&DOS_DATE.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&comp_size.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra length
            central.extend_from_slice(&0u16.to_le_bytes()); // comment length
            central.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let cd_offset = body.len() as u32;
        let cd_size = central.len() as u32;
        let count = u16::try_from(self.parts.len()).unwrap_or(u16::MAX);
        body.extend_from_slice(&central);
        body.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // this disk
        body.extend_from_slice(&0u16.to_le_bytes()); // central dir disk
        body.extend_from_slice(&count.to_le_bytes());
        body.extend_from_slice(&count.to_le_bytes());
        body.extend_from_slice(&cd_size.to_le_bytes());
        body.extend_from_slice(&cd_offset.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // comment length
        body
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

// ── XLSX writer ────────────────────────────────────────────────────────────

const MAX_ROWS: u32 = 1_048_576;
const MAX_COLS: u32 = 16_384;
const MAX_CELLS: usize = 1_000_000;
const MAX_TEXT: usize = 32_767;
const MAX_SHEET_NAME: usize = 31;
const MAX_BYTES: usize = 256 * 1024 * 1024;
const FIXED_TS: &str = "1980-01-01T00:00:00Z";

const NS_MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const NS_R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const NS_PKG_REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const NS_CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const NS_CP: &str = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties";
const NS_DC: &str = "http://purl.org/dc/elements/1.1/";
const NS_DCTERMS: &str = "http://purl.org/dc/terms/";
const NS_XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const NS_EP: &str = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties";
const NS_VT: &str = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes";
const NS_OD_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const NS_CORE_REL: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";

/// Row / cell statistics for a workbook.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SheetStats {
    /// Number of non-empty rows across all sheets (recomputed at finish).
    pub rows: usize,
    /// Number of cells written across all sheets.
    pub cells: usize,
}

#[derive(Debug, Clone)]
struct Font {
    bold: bool,
    italic: bool,
    underline: bool,
    size: u32,
    name: String,
    color: Option<String>,
}

#[derive(Debug, Clone)]
enum Fill {
    None,
    Gray125,
    Solid(String),
}

impl Fill {
    fn pattern(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Gray125 => "gray125",
            Self::Solid(_) => "solid",
        }
    }
}

#[derive(Debug, Clone)]
struct Xf {
    font_id: usize,
    fill_id: usize,
    num_fmt_id: u32,
    border_id: usize,
    horizontal: Option<String>,
    vertical: Option<String>,
    wrap_text: bool,
}

#[derive(Debug, Default)]
struct StyleBook {
    style_index: BTreeMap<String, usize>,
    fonts: Vec<Font>,
    font_by_key: BTreeMap<String, usize>,
    fills: Vec<Fill>,
    fill_by_key: BTreeMap<String, usize>,
    xfs: Vec<Xf>,
    xf_by_key: BTreeMap<String, usize>,
    numfmts: BTreeMap<u32, String>,
    next_numfmt: u32,
}

#[derive(Debug, Clone)]
struct Cell {
    ref_: String,
    style: Option<usize>,
    blank: bool,
    t: Option<String>,
    v: Option<String>,
    formula: Option<String>,
}

#[derive(Debug, Clone)]
struct Row {
    r: u32,
    height: Option<u32>,
    cells: BTreeMap<u32, Cell>,
}

#[derive(Debug, Clone)]
struct Column {
    min: u32,
    max: u32,
    width: Option<f64>,
    hidden: bool,
}

#[derive(Debug, Clone)]
struct Sheet {
    name: String,
    rows: Vec<Row>,
    row_by_r: BTreeMap<u32, usize>,
    cols: Vec<Column>,
    merges: Vec<String>,
    freeze: Option<String>,
    filter: Option<String>,
    tab_color: Option<String>,
    next_row: u32,
    next_col: u32,
    max_row: u32,
    max_col: u32,
    current_row: Option<usize>,
}

/// Deterministic XLSX workbook writer.
///
/// Feeds on the `amin:` document grammar (`style`, `sheet`, `row`, `column`,
/// `merge`, `freeze`, `autofilter`, `cell`) and builds an OOXML package with
/// fixed metadata timestamps and sorted ZIP entries.
#[derive(Debug)]
pub struct XlsxWriter {
    title: String,
    author: String,
    subject: Option<String>,
    keywords: Option<String>,
    description: Option<String>,
    sheets: Vec<Sheet>,
    sheet_names: BTreeSet<String>,
    current: Option<usize>,
    pending: Option<BTreeMap<String, String>>,
    error: Option<String>,
    stats: SheetStats,
    styles: StyleBook,
}

impl Default for XlsxWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl XlsxWriter {
    /// Create a writer with default metadata (`Amin Content` / `Amin`).
    #[must_use]
    pub fn new() -> Self {
        let mut writer = Self {
            title: "Amin Content".to_string(),
            author: "Amin".to_string(),
            subject: None,
            keywords: None,
            description: None,
            sheets: Vec::new(),
            sheet_names: BTreeSet::new(),
            current: None,
            pending: None,
            error: None,
            stats: SheetStats::default(),
            styles: StyleBook::new(),
        };
        writer.init_styles();
        writer
    }

    /// Create a writer with constructor metadata (the Perl `new(%o)` form).
    #[must_use]
    pub fn from_meta(meta: XlsxMeta) -> Self {
        let mut writer = Self::new();
        writer.title = meta.title.unwrap_or_else(|| "Amin Content".to_string());
        writer.author = meta.author.unwrap_or_else(|| "Amin".to_string());
        writer.subject = meta.subject;
        writer.keywords = meta.keywords;
        writer.description = meta.description;
        writer
    }

    /// Format id of this writer.
    #[must_use]
    pub fn format(&self) -> &'static str {
        "xlsx"
    }

    /// MIME type of this writer's output.
    #[must_use]
    pub fn mime(&self) -> &'static str {
        XLSX_MIME
    }

    /// First recorded grammar error, if any.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Current statistics (rows is recomputed by [`finish`](Self::finish)).
    #[must_use]
    pub fn stats(&self) -> &SheetStats {
        &self.stats
    }

    /// Number of sheets started.
    #[must_use]
    pub fn sheet_count(&self) -> usize {
        self.sheets.len()
    }

    /// Whether `ln` is a text-carrying element (`cell`).
    #[must_use]
    pub fn is_text_element(&self, ln: &str) -> bool {
        ln == "cell"
    }

    /// Apply document-element metadata (non-empty attributes override).
    pub fn start_document(&mut self, attrs: &BTreeMap<String, String>) {
        if let Some(v) = attrs.get("title") {
            if !v.is_empty() {
                self.title = v.clone();
            }
        }
        if let Some(v) = attrs.get("author") {
            if !v.is_empty() {
                self.author = v.clone();
            }
        }
        if let Some(v) = attrs.get("subject") {
            if !v.is_empty() {
                self.subject = Some(v.clone());
            }
        }
        if let Some(v) = attrs.get("keywords") {
            if !v.is_empty() {
                self.keywords = Some(v.clone());
            }
        }
        if let Some(v) = attrs.get("description") {
            if !v.is_empty() {
                self.description = Some(v.clone());
            }
        }
    }

    /// Process one grammar element start.
    pub fn handle_start(&mut self, ln: &str, attrs: &BTreeMap<String, String>) {
        if self.error.is_some() {
            return;
        }
        match ln {
            "style" => {
                let Some(id) = attrs.get("id").filter(|v| !v.is_empty()) else {
                    self.fail("amin:style requires an id");
                    return;
                };
                let id = id.to_string();
                self.register_style(&id, attrs);
            }
            "sheet" => self.start_sheet(attrs),
            "row" => self.start_row(attrs),
            "column" => self.add_column(attrs),
            "merge" => self.add_merge(attrs),
            "freeze" => self.set_freeze(attrs),
            "autofilter" => self.set_filter(attrs),
            "cell" => {
                self.pending = Some(attrs.clone());
            }
            _ => {}
        }
    }

    /// Process character data for a text element.
    pub fn handle_text(&mut self, ln: &str, text: &str, attrs: &BTreeMap<String, String>) {
        if self.error.is_some() {
            return;
        }
        if ln != "cell" {
            return;
        }
        let mut a = self.pending.clone().unwrap_or_else(|| attrs.clone());
        a.insert("_wrote_text".to_string(), "1".to_string());
        if let Some(p) = &mut self.pending {
            p.insert("_wrote_text".to_string(), "1".to_string());
        }
        self.write_cell(&a, text);
    }

    /// Process one grammar element end.
    pub fn handle_end(&mut self, ln: &str) {
        if ln == "cell" {
            if let Some(a) = self.pending.take() {
                if !truth(a.get("_wrote_text").map(String::as_str)) {
                    let ty = a.get("type").map_or(String::new(), |s| s.to_lowercase());
                    if ty == "blank" {
                        self.write_cell(&a, "");
                    }
                }
            }
            return;
        }
        if ln == "row" {
            if let Some(sidx) = self.current {
                self.sheets[sidx].current_row = None;
            }
            return;
        }
        if ln == "sheet" {
            self.current = None;
        }
    }

    /// Finish the workbook, returning `(bytes, error)` like the Perl writer.
    pub fn finish(&mut self) -> (Option<Vec<u8>>, Option<String>) {
        if let Some(err) = &self.error {
            return (None, Some(err.clone()));
        }
        if self.sheets.is_empty() {
            return (
                None,
                Some("amin:document format=xlsx requires at least one amin:sheet".to_string()),
            );
        }
        self.stats.rows = self
            .sheets
            .iter()
            .flat_map(|s| s.rows.iter())
            .filter(|r| !r.cells.is_empty())
            .count();
        match self.build() {
            Ok(bytes) => {
                if bytes.len() > MAX_BYTES {
                    return (None, Some("xlsx output exceeds the 256 MiB cap".to_string()));
                }
                (Some(bytes), None)
            }
            Err(err) => (None, Some(format!("xlsx build failed: {err}"))),
        }
    }

    /// Convenience wrapper returning a `Result`.
    ///
    /// # Errors
    /// Returns the first grammar/build error, if any.
    pub fn finish_result(&mut self) -> Result<Vec<u8>, String> {
        match self.finish() {
            (Some(bytes), _) => Ok(bytes),
            (_, Some(err)) => Err(err),
            (None, None) => Err("unsupported content format".to_string()),
        }
    }

    // ── styles ─────────────────────────────────────────────────────────────

    fn init_styles(&mut self) {
        self.font_id(Font {
            bold: false,
            italic: false,
            underline: false,
            size: 11,
            name: "Calibri".to_string(),
            color: None,
        });
        self.styles.fills.push(Fill::None);
        self.styles.fill_by_key.insert("none".to_string(), 0);
        self.styles.fills.push(Fill::Gray125);
        self.styles.fill_by_key.insert("gray125".to_string(), 1);
        self.xf_id(Xf {
            font_id: 0,
            fill_id: 0,
            num_fmt_id: 0,
            border_id: 0,
            horizontal: None,
            vertical: None,
            wrap_text: false,
        });
        self.styles.style_index.insert("default".to_string(), 0);

        let mut a = BTreeMap::new();
        a.insert("numfmt".to_string(), "date".to_string());
        self.register_style("__date", &a);
        a.insert("numfmt".to_string(), "datetime".to_string());
        self.register_style("__datetime", &a);
    }

    fn register_style(&mut self, id: &str, a: &BTreeMap<String, String>) {
        if self.styles.style_index.contains_key(id) {
            return;
        }
        let size = int_between(a.get("size").map(String::as_str), 1, 409).unwrap_or(11);
        let name = font_name(a.get("font").map(String::as_str));
        let font_id = self.font_id(Font {
            bold: truth(a.get("bold").map(String::as_str)),
            italic: truth(a.get("italic").map(String::as_str)),
            underline: truth(a.get("underline").map(String::as_str)),
            size,
            name,
            color: argb(a.get("color").map(String::as_str)),
        });
        let fill_id = match argb(a.get("fill").map(String::as_str)) {
            Some(c) => self.fill_id(&c),
            None => 0,
        };
        let fmt = a.get("numfmt").or_else(|| a.get("format")).cloned();
        let num_fmt_id = self.numfmt_id(fmt.as_deref());
        let horizontal = a.get("align").cloned();
        let vertical = a.get("valign").cloned();
        let wrap_text = truth(a.get("wrap").map(String::as_str));
        let xf_id = self.xf_id(Xf {
            font_id,
            fill_id,
            num_fmt_id,
            border_id: 0,
            horizontal,
            vertical,
            wrap_text,
        });
        self.styles.style_index.insert(id.to_string(), xf_id);
    }

    fn font_id(&mut self, font: Font) -> usize {
        let key = format!(
            "{}|{}|{}|{}|{}|{}",
            if font.bold { 1 } else { 0 },
            if font.italic { 1 } else { 0 },
            if font.underline { 1 } else { 0 },
            font.size,
            font.name,
            font.color.as_deref().unwrap_or("")
        );
        if let Some(&id) = self.styles.font_by_key.get(&key) {
            return id;
        }
        let id = self.styles.fonts.len();
        self.styles.fonts.push(font);
        self.styles.font_by_key.insert(key, id);
        id
    }

    fn fill_id(&mut self, argb: &str) -> usize {
        if let Some(&id) = self.styles.fill_by_key.get(argb) {
            return id;
        }
        let id = self.styles.fills.len();
        self.styles.fills.push(Fill::Solid(argb.to_string()));
        self.styles.fill_by_key.insert(argb.to_string(), id);
        id
    }

    fn xf_id(&mut self, xf: Xf) -> usize {
        let mut parts = vec![
            xf.font_id.to_string(),
            xf.fill_id.to_string(),
            xf.num_fmt_id.to_string(),
            xf.border_id.to_string(),
        ];
        if let Some(h) = &xf.horizontal {
            parts.push(format!("horizontal={h}"));
        }
        if let Some(v) = &xf.vertical {
            parts.push(format!("vertical={v}"));
        }
        if xf.wrap_text {
            parts.push("wrapText=1".to_string());
        }
        let key = parts.join("|");
        if let Some(&id) = self.styles.xf_by_key.get(&key) {
            return id;
        }
        let id = self.styles.xfs.len();
        self.styles.xfs.push(xf);
        self.styles.xf_by_key.insert(key, id);
        id
    }

    fn numfmt_id(&mut self, fmt: Option<&str>) -> u32 {
        let Some(fmt) = fmt else { return 0 };
        if fmt.is_empty() {
            return 0;
        }
        match fmt.to_lowercase().as_str() {
            "general" => return 0,
            "integer" => return 1,
            "decimal" => return 2,
            "money" => return 4,
            "percent" => return 10,
            "date" => return 164,
            "datetime" => return 165,
            _ => {}
        }
        if fmt.bytes().all(|b| b.is_ascii_digit()) {
            return fmt.parse::<u32>().unwrap_or(u32::MAX);
        }
        if let Some((&id, _)) = self.styles.numfmts.iter().find(|(_, code)| code.as_str() == fmt) {
            return id;
        }
        let id = self.styles.next_numfmt;
        self.styles.next_numfmt += 1;
        self.styles.numfmts.insert(id, fmt.to_string());
        id
    }

    // ── sheets / rows / cells ──────────────────────────────────────────────

    fn fail(&mut self, msg: &str) {
        if self.error.is_none() {
            self.error = Some(msg.to_string());
        }
    }

    fn start_sheet(&mut self, a: &BTreeMap<String, String>) {
        if self.current.is_some() {
            self.fail("nested amin:sheet is not supported");
            return;
        }
        let n = self.sheets.len();
        let raw = a
            .get("name")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("Sheet{}", n + 1));
        let name = raw.trim().to_string();
        if name.is_empty() {
            self.fail("sheet name is empty");
            return;
        }
        if name.chars().count() > MAX_SHEET_NAME {
            self.fail(&format!(
                "sheet name '{name}' is longer than {MAX_SHEET_NAME} characters"
            ));
            return;
        }
        if name
            .chars()
            .any(|c| matches!(c, '[' | ']' | ':' | '*' | '?' | '/' | '\\'))
        {
            self.fail(&format!(
                "sheet name '{name}' contains an illegal character"
            ));
            return;
        }
        let key = name.to_lowercase();
        if !self.sheet_names.insert(key) {
            self.fail(&format!("duplicate sheet name '{name}'"));
            return;
        }
        let tab_color = argb(a.get("tab-color").map(String::as_str));
        self.sheets.push(Sheet {
            name,
            rows: Vec::new(),
            row_by_r: BTreeMap::new(),
            cols: Vec::new(),
            merges: Vec::new(),
            freeze: None,
            filter: None,
            tab_color,
            next_row: 1,
            next_col: 1,
            max_row: 0,
            max_col: 0,
            current_row: None,
        });
        self.current = Some(self.sheets.len() - 1);
    }

    fn ensure_row(&mut self, sidx: usize, r: u32) -> Result<usize, String> {
        if r < 1 || r > MAX_ROWS {
            return Err(format!("row {r} is out of range"));
        }
        let sheet = &mut self.sheets[sidx];
        if let Some(&idx) = sheet.row_by_r.get(&r) {
            return Ok(idx);
        }
        let idx = sheet.rows.len();
        sheet.rows.push(Row {
            r,
            height: None,
            cells: BTreeMap::new(),
        });
        sheet.row_by_r.insert(r, idx);
        Ok(idx)
    }

    fn start_row(&mut self, a: &BTreeMap<String, String>) {
        let Some(sidx) = self.current else {
            self.fail("amin:row outside amin:sheet");
            return;
        };
        let r = if let Some(raw) = a.get("r").filter(|v| !v.is_empty()) {
            match int_between(Some(raw), 1, MAX_ROWS) {
                Some(v) => v,
                None => {
                    self.fail(&format!("row '{raw}' is out of range"));
                    return;
                }
            }
        } else {
            self.sheets[sidx].next_row
        };
        let row_idx = match self.ensure_row(sidx, r) {
            Ok(idx) => idx,
            Err(msg) => {
                self.fail(&msg);
                return;
            }
        };
        let height_raw = a.get("height").or_else(|| a.get("ht"));
        if let Some(raw) = height_raw.filter(|v| !v.is_empty()) {
            let Some(h) = int_between(Some(raw), 0, 409) else {
                self.fail(&format!("row height '{raw}' is out of range"));
                return;
            };
            self.sheets[sidx].rows[row_idx].height = Some(h);
        }
        let sheet = &mut self.sheets[sidx];
        sheet.current_row = Some(row_idx);
        sheet.next_row = r + 1;
        sheet.next_col = 1;
    }

    fn write_cell(&mut self, a: &BTreeMap<String, String>, text: &str) {
        let Some(sidx) = self.current else {
            self.fail("amin:cell outside amin:sheet");
            return;
        };
        let Some(cur_idx) = self.sheets[sidx].current_row else {
            self.fail("amin:cell outside amin:row");
            return;
        };
        let mut row_idx = cur_idx;
        let col: u32;
        let r: u32;
        let cell_ref: String;
        if let Some(raw_ref) = a.get("ref").filter(|v| !v.is_empty()) {
            let Some((c, rr)) = split_ref(raw_ref) else {
                self.fail(&format!("invalid cell ref '{raw_ref}'"));
                return;
            };
            match self.ensure_row(sidx, rr) {
                Ok(idx) => {
                    row_idx = idx;
                    self.sheets[sidx].current_row = Some(idx);
                }
                Err(msg) => {
                    self.fail(&msg);
                    return;
                }
            }
            col = c;
            r = rr;
            cell_ref = raw_ref.to_uppercase();
        } else {
            let sheet = &self.sheets[sidx];
            col = sheet.next_col;
            r = sheet.rows[row_idx].r;
            cell_ref = format!("{}{}", num_to_col(col), r);
        }
        if col < 1 || col > MAX_COLS {
            self.fail(&format!("cell {cell_ref} column is out of range"));
            return;
        }
        {
            let sheet = &mut self.sheets[sidx];
            sheet.next_col = col + 1;
            if col > sheet.max_col {
                sheet.max_col = col;
            }
            if r > sheet.max_row {
                sheet.max_row = r;
            }
        }

        let mut type_ = a
            .get("type")
            .map_or("string", String::as_str)
            .to_lowercase();
        type_.retain(|c| !c.is_whitespace());
        let value = text.trim().to_string();
        let mut cell = Cell {
            ref_: cell_ref.clone(),
            style: None,
            blank: false,
            t: None,
            v: None,
            formula: None,
        };
        if let Some(style_id) = a.get("style") {
            cell.style = Some(*self.styles.style_index.get(style_id).unwrap_or(&0));
        }
        match type_.as_str() {
            "blank" => {
                cell.blank = true;
            }
            "string" | "text" => {
                if value.chars().count() > MAX_TEXT {
                    self.fail(&format!(
                        "cell {cell_ref} text exceeds {MAX_TEXT} characters"
                    ));
                    return;
                }
                cell.t = Some("inlineStr".to_string());
                cell.v = Some(value);
            }
            "number" | "decimal" | "integer" => {
                if !is_number(&value) {
                    self.fail(&format!(
                        "cell {cell_ref} has an invalid number '{value}'"
                    ));
                    return;
                }
                cell.v = Some(value);
            }
            "date" | "datetime" => {
                let Some(serial) = excel_serial(&value) else {
                    self.fail(&format!("cell {cell_ref} has an invalid date '{value}'"));
                    return;
                };
                cell.v = Some(serial);
                if cell.style.is_none() {
                    let key = if type_ == "date" {
                        "__date"
                    } else {
                        "__datetime"
                    };
                    cell.style = Some(*self.styles.style_index.get(key).unwrap_or(&0));
                }
            }
            "formula" => {
                let f = value
                    .strip_prefix('=')
                    .unwrap_or(&value)
                    .to_string();
                if f.is_empty() {
                    self.fail(&format!("cell {cell_ref} has an empty formula"));
                    return;
                }
                cell.formula = Some(f);
                cell.v = Some("0".to_string());
            }
            "bool" | "boolean" => {
                cell.t = Some("b".to_string());
                cell.v = Some(if truth(Some(value.as_str())) {
                    "1".to_string()
                } else {
                    "0".to_string()
                });
            }
            other => {
                self.fail(&format!(
                    "cell {cell_ref} has unsupported type '{other}'"
                ));
                return;
            }
        }

        let replaced = self.sheets[sidx].rows[row_idx]
            .cells
            .insert(col, cell)
            .is_some();
        if replaced {
            self.stats.cells = self.stats.cells.saturating_sub(1);
        }
        self.stats.cells += 1;
        if self.stats.cells > MAX_CELLS {
            self.fail(&format!(
                "spreadsheet exceeds the {MAX_CELLS}-cell cap"
            ));
        }
    }

    fn add_column(&mut self, a: &BTreeMap<String, String>) {
        let Some(sidx) = self.current else {
            self.fail("amin:column outside amin:sheet");
            return;
        };
        let next = self.sheets[sidx]
            .cols
            .last()
            .map(|c| c.max + 1)
            .unwrap_or(1);
        let min_raw = a.get("index").or_else(|| a.get("min"));
        let min = match min_raw {
            Some(raw) if !raw.is_empty() => match int_between(Some(raw), 1, MAX_COLS) {
                Some(v) => v,
                None => {
                    self.fail(&format!("column '{raw}' is out of range"));
                    return;
                }
            },
            _ => next,
        };
        let max = match a.get("max").filter(|v| !v.is_empty()) {
            Some(raw) => int_between(Some(raw), 1, MAX_COLS),
            None => Some(min),
        };
        let Some(max) = max else {
            self.fail("column range is invalid");
            return;
        };
        if max < min {
            self.fail("column range is invalid");
            return;
        }
        let width = if let Some(raw) = a.get("width") {
            if !valid_width(raw) {
                self.fail(&format!("column width '{raw}' is invalid"));
                return;
            }
            let w = raw.parse::<f64>().unwrap_or(-1.0);
            if !(0.0..=255.0).contains(&w) {
                self.fail(&format!("column width '{raw}' is invalid"));
                return;
            }
            Some(w)
        } else {
            None
        };
        let hidden = truth(a.get("hidden").map(String::as_str));
        self.sheets[sidx].cols.push(Column {
            min,
            max,
            width,
            hidden,
        });
    }

    fn add_merge(&mut self, a: &BTreeMap<String, String>) {
        let Some(sidx) = self.current else {
            self.fail("amin:merge outside amin:sheet");
            return;
        };
        let raw = a
            .get("ref")
            .or_else(|| a.get("range"))
            .map_or("", String::as_str);
        let ref_s = raw.to_uppercase();
        let Some((left, right)) = ref_s.split_once(':') else {
            self.fail(&format!("invalid merge ref '{ref_s}'"));
            return;
        };
        if !is_a1_pattern(left) || !is_a1_pattern(right) {
            self.fail(&format!("invalid merge ref '{ref_s}'"));
            return;
        }
        let (Some((c1, r1)), Some((c2, r2))) = (split_ref(left), split_ref(right)) else {
            self.fail(&format!("merge ref '{ref_s}' is out of range"));
            return;
        };
        if c2 < c1 || r2 < r1 {
            self.fail(&format!("merge ref '{ref_s}' is reversed"));
            return;
        }
        let sheet = &mut self.sheets[sidx];
        sheet.merges.push(ref_s);
        if c2 > sheet.max_col {
            sheet.max_col = c2;
        }
        if r2 > sheet.max_row {
            sheet.max_row = r2;
        }
    }

    fn set_freeze(&mut self, a: &BTreeMap<String, String>) {
        let Some(sidx) = self.current else {
            self.fail("amin:freeze outside amin:sheet");
            return;
        };
        let raw = a
            .get("ref")
            .or_else(|| a.get("cell"))
            .map_or("", String::as_str);
        let ref_s = raw.to_uppercase();
        if split_ref(&ref_s).is_none() {
            self.fail(&format!("invalid freeze ref '{ref_s}'"));
            return;
        }
        self.sheets[sidx].freeze = Some(ref_s);
    }

    fn set_filter(&mut self, a: &BTreeMap<String, String>) {
        let Some(sidx) = self.current else {
            self.fail("amin:autofilter outside amin:sheet");
            return;
        };
        let raw = a
            .get("ref")
            .or_else(|| a.get("range"))
            .map_or("", String::as_str);
        let ref_s = raw.to_uppercase();
        let valid = match ref_s.split_once(':') {
            Some((left, right)) => is_a1_pattern(left) && is_a1_pattern(right),
            None => is_a1_pattern(&ref_s),
        };
        if !valid {
            self.fail(&format!("invalid autofilter ref '{ref_s}'"));
            return;
        }
        self.sheets[sidx].filter = Some(ref_s);
    }

    // ── package build ──────────────────────────────────────────────────────

    fn build(&self) -> Result<Vec<u8>, String> {
        let mut pkg = OoxmlPackage::new();
        for (i, sheet) in self.sheets.iter().enumerate() {
            pkg.add_part(
                &format!("xl/worksheets/sheet{}.xml", i + 1),
                self.sheet_xml(sheet).as_bytes(),
            )?;
        }
        pkg.add_part("xl/styles.xml", self.styles_xml().as_bytes())?;
        pkg.add_part("xl/workbook.xml", self.workbook_xml().as_bytes())?;
        pkg.add_part(
            "xl/_rels/workbook.xml.rels",
            self.workbook_rels_xml().as_bytes(),
        )?;
        pkg.add_part("_rels/.rels", self.root_rels_xml().as_bytes())?;
        pkg.add_part("[Content_Types].xml", self.content_types_xml().as_bytes())?;
        pkg.add_part("docProps/core.xml", self.core_xml().as_bytes())?;
        pkg.add_part("docProps/app.xml", self.app_xml().as_bytes())?;
        Ok(pkg.finish())
    }

    fn sheet_xml(&self, sheet: &Sheet) -> String {
        let mut xml = format!(
            "{}<worksheet xmlns=\"{NS_MAIN}\" xmlns:r=\"{NS_R}\">",
            xml_decl()
        );
        if let Some(tab) = &sheet.tab_color {
            let _ = write!(xml, "<sheetPr><tabColor rgb=\"{tab}\"/></sheetPr>");
        }
        if sheet.max_row > 0 && sheet.max_col > 0 {
            let _ = write!(
                xml,
                "<dimension ref=\"A1:{}{}\"/>",
                num_to_col(sheet.max_col),
                sheet.max_row
            );
        }
        xml.push_str(&Self::sheet_views(sheet));
        xml.push_str("<sheetFormatPr defaultRowHeight=\"15\"/>");
        xml.push_str(&Self::cols_xml(sheet));
        xml.push_str("<sheetData>");
        let mut rows: Vec<&Row> = sheet.rows.iter().collect();
        rows.sort_by_key(|r| r.r);
        for row in rows {
            if row.cells.is_empty() {
                continue;
            }
            let _ = write!(xml, "<row r=\"{}\"", row.r);
            if let Some(h) = row.height {
                let _ = write!(xml, " ht=\"{h}\" customHeight=\"1\"");
            }
            xml.push('>');
            for cell in row.cells.values() {
                xml.push_str(&cell_xml(cell));
            }
            xml.push_str("</row>");
        }
        xml.push_str("</sheetData>");
        if let Some(filter) = &sheet.filter {
            let _ = write!(xml, "<autoFilter ref=\"{filter}\"/>");
        }
        if !sheet.merges.is_empty() {
            let _ = write!(xml, "<mergeCells count=\"{}\">", sheet.merges.len());
            for m in &sheet.merges {
                let _ = write!(xml, "<mergeCell ref=\"{m}\"/>");
            }
            xml.push_str("</mergeCells>");
        }
        xml.push_str("</worksheet>");
        xml
    }

    fn sheet_views(sheet: &Sheet) -> String {
        const PLAIN: &str = "<sheetViews><sheetView workbookViewId=\"0\"/></sheetViews>";
        let Some(freeze) = &sheet.freeze else {
            return PLAIN.to_string();
        };
        let Some((col, row)) = split_ref(freeze) else {
            return PLAIN.to_string();
        };
        let xs = if col > 1 { col - 1 } else { 0 };
        let ys = if row > 1 { row - 1 } else { 0 };
        if xs == 0 && ys == 0 {
            return PLAIN.to_string();
        }
        let pane = if xs != 0 && ys != 0 {
            "bottomRight"
        } else if ys != 0 {
            "bottomLeft"
        } else {
            "topRight"
        };
        let mut attrs = String::new();
        if xs != 0 {
            let _ = write!(attrs, " xSplit=\"{xs}\"");
        }
        if ys != 0 {
            let _ = write!(attrs, " ySplit=\"{ys}\"");
        }
        format!(
            "<sheetViews><sheetView workbookViewId=\"0\"><pane{attrs} topLeftCell=\"{freeze}\" activePane=\"{pane}\" state=\"frozen\"/><selection pane=\"{pane}\" activeCell=\"{freeze}\" sqref=\"{freeze}\"/></sheetView></sheetViews>"
        )
    }

    fn cols_xml(sheet: &Sheet) -> String {
        let cols: Vec<&Column> = sheet
            .cols
            .iter()
            .filter(|c| c.width.is_some() || c.hidden)
            .collect();
        if cols.is_empty() {
            return String::new();
        }
        let mut xml = String::from("<cols>");
        for c in cols {
            let _ = write!(xml, "<col min=\"{}\" max=\"{}\"", c.min, c.max);
            if let Some(w) = c.width {
                let mut s = format!("{w:.2}");
                while s.ends_with('0') {
                    s.pop();
                }
                if s.ends_with('.') {
                    s.pop();
                }
                let _ = write!(xml, " width=\"{s}\" customWidth=\"1\"");
            }
            if c.hidden {
                xml.push_str(" hidden=\"1\"");
            }
            xml.push_str("/>");
        }
        xml.push_str("</cols>");
        xml
    }

    fn styles_xml(&self) -> String {
        let s = &self.styles;
        let mut xml = format!(
            "{}<styleSheet xmlns=\"{NS_MAIN}\">",
            xml_decl()
        );
        let numfmts: Vec<(&u32, &String)> = s.numfmts.iter().collect();
        if !numfmts.is_empty() {
            let _ = write!(xml, "<numFmts count=\"{}\">", numfmts.len());
            for (id, code) in numfmts {
                let _ = write!(
                    xml,
                    "<numFmt numFmtId=\"{id}\" formatCode=\"{}\"/>",
                    xml_esc(code)
                );
            }
            xml.push_str("</numFmts>");
        }
        let _ = write!(xml, "<fonts count=\"{}\">", s.fonts.len());
        for f in &s.fonts {
            xml.push_str("<font>");
            if f.bold {
                xml.push_str("<b/>");
            }
            if f.italic {
                xml.push_str("<i/>");
            }
            if f.underline {
                xml.push_str("<u/>");
            }
            let _ = write!(xml, "<sz val=\"{}\"/>", f.size);
            if let Some(c) = &f.color {
                let _ = write!(xml, "<color rgb=\"{c}\"/>");
            }
            let _ = write!(xml, "<name val=\"{}\"/>", xml_esc(&f.name));
            xml.push_str("<family val=\"2\"/></font>");
        }
        xml.push_str("</fonts>");
        let _ = write!(xml, "<fills count=\"{}\">", s.fills.len());
        for fill in &s.fills {
            if let Fill::Solid(fg) = fill {
                let _ = write!(
                    xml,
                    "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"{fg}\"/><bgColor indexed=\"64\"/></patternFill></fill>"
                );
            } else {
                let _ = write!(
                    xml,
                    "<fill><patternFill patternType=\"{}\"/></fill>",
                    fill.pattern()
                );
            }
        }
        xml.push_str("</fills>");
        xml.push_str("<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>");
        xml.push_str("<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>");
        let _ = write!(xml, "<cellXfs count=\"{}\">", s.xfs.len());
        for xf in &s.xfs {
            let _ = write!(
                xml,
                "<xf numFmtId=\"{}\" fontId=\"{}\" fillId=\"{}\" borderId=\"{}\" xfId=\"0\"",
                xf.num_fmt_id, xf.font_id, xf.fill_id, xf.border_id
            );
            if xf.num_fmt_id != 0 {
                xml.push_str(" applyNumberFormat=\"1\"");
            }
            if xf.font_id != 0 {
                xml.push_str(" applyFont=\"1\"");
            }
            if xf.fill_id != 0 {
                xml.push_str(" applyFill=\"1\"");
            }
            let has_align =
                xf.horizontal.is_some() || xf.vertical.is_some() || xf.wrap_text;
            if has_align {
                xml.push_str(" applyAlignment=\"1\"><alignment");
                if let Some(h) = &xf.horizontal {
                    let _ = write!(xml, " horizontal=\"{h}\"");
                }
                if let Some(v) = &xf.vertical {
                    let _ = write!(xml, " vertical=\"{v}\"");
                }
                if xf.wrap_text {
                    xml.push_str(" wrapText=\"1\"");
                }
                xml.push_str("/></xf>");
            } else {
                xml.push_str("/>");
            }
        }
        xml.push_str("</cellXfs>");
        xml.push_str("<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles>");
        xml.push_str("</styleSheet>");
        xml
    }

    fn workbook_xml(&self) -> String {
        let mut xml = format!(
            "{}<workbook xmlns=\"{NS_MAIN}\" xmlns:r=\"{NS_R}\"><bookViews><workbookView xWindow=\"0\" yWindow=\"0\" windowWidth=\"24000\" windowHeight=\"16000\"/></bookViews><sheets>",
            xml_decl()
        );
        for (i, sheet) in self.sheets.iter().enumerate() {
            let _ = write!(
                xml,
                "<sheet name=\"{}\" sheetId=\"{}\" r:id=\"rId{}\"/>",
                xml_esc(&sheet.name),
                i + 1,
                i + 1
            );
        }
        xml.push_str("</sheets><calcPr calcId=\"191029\"/></workbook>");
        xml
    }

    fn workbook_rels_xml(&self) -> String {
        let n = self.sheets.len();
        let mut xml = format!(
            "{}<Relationships xmlns=\"{NS_PKG_REL}\">",
            xml_decl()
        );
        for i in 1..=n {
            let _ = write!(
                xml,
                "<Relationship Id=\"rId{i}\" Type=\"{NS_OD_REL}/worksheet\" Target=\"worksheets/sheet{i}.xml\"/>"
            );
        }
        let _ = write!(
            xml,
            "<Relationship Id=\"rId{}\" Type=\"{NS_OD_REL}/styles\" Target=\"styles.xml\"/>",
            n + 1
        );
        xml.push_str("</Relationships>");
        xml
    }

    fn root_rels_xml(&self) -> String {
        format!(
            "{}<Relationships xmlns=\"{NS_PKG_REL}\"><Relationship Id=\"rId1\" Type=\"{NS_OD_REL}/officeDocument\" Target=\"xl/workbook.xml\"/><Relationship Id=\"rId2\" Type=\"{NS_CORE_REL}\" Target=\"docProps/core.xml\"/><Relationship Id=\"rId3\" Type=\"{NS_OD_REL}/extended-properties\" Target=\"docProps/app.xml\"/></Relationships>",
            xml_decl()
        )
    }

    fn content_types_xml(&self) -> String {
        let main = "application/vnd.openxmlformats-officedocument.spreadsheetml";
        let mut xml = format!(
            "{}<Types xmlns=\"{NS_CT}\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"{main}.sheet.main+xml\"/><Override PartName=\"/xl/styles.xml\" ContentType=\"{main}.styles+xml\"/><Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/><Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>",
            xml_decl()
        );
        for i in 1..=self.sheets.len() {
            let _ = write!(
                xml,
                "<Override PartName=\"/xl/worksheets/sheet{i}.xml\" ContentType=\"{main}.worksheet+xml\"/>"
            );
        }
        xml.push_str("</Types>");
        xml
    }

    fn core_xml(&self) -> String {
        let mut xml = format!(
            "{}<cp:coreProperties xmlns:cp=\"{NS_CP}\" xmlns:dc=\"{NS_DC}\" xmlns:dcterms=\"{NS_DCTERMS}\" xmlns:xsi=\"{NS_XSI}\"><dc:title>{}</dc:title><dc:creator>{}</dc:creator>",
            xml_decl(),
            xml_esc(&self.title),
            xml_esc(&self.author)
        );
        if let Some(s) = &self.subject {
            if !s.is_empty() {
                let _ = write!(xml, "<dc:subject>{}</dc:subject>", xml_esc(s));
            }
        }
        if let Some(k) = &self.keywords {
            if !k.is_empty() {
                let _ = write!(xml, "<cp:keywords>{}</cp:keywords>", xml_esc(k));
            }
        }
        if let Some(d) = &self.description {
            if !d.is_empty() {
                let _ = write!(xml, "<dc:description>{}</dc:description>", xml_esc(d));
            }
        }
        let _ = write!(
            xml,
            "<dcterms:created xsi:type=\"dcterms:W3CDTF\">{FIXED_TS}</dcterms:created><dcterms:modified xsi:type=\"dcterms:W3CDTF\">{FIXED_TS}</dcterms:modified></cp:coreProperties>"
        );
        xml
    }

    fn app_xml(&self) -> String {
        format!(
            "{}<Properties xmlns=\"{NS_EP}\" xmlns:vt=\"{NS_VT}\"><Application>Amin</Application></Properties>",
            xml_decl()
        )
    }
}

impl StyleBook {
    fn new() -> Self {
        let mut numfmts = BTreeMap::new();
        numfmts.insert(164, "yyyy-mm-dd".to_string());
        numfmts.insert(165, "yyyy-mm-dd hh:mm:ss".to_string());
        Self {
            style_index: BTreeMap::new(),
            fonts: Vec::new(),
            font_by_key: BTreeMap::new(),
            fills: Vec::new(),
            fill_by_key: BTreeMap::new(),
            xfs: Vec::new(),
            xf_by_key: BTreeMap::new(),
            numfmts,
            next_numfmt: 166,
        }
    }
}

fn xml_decl() -> &'static str {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
}

fn cell_xml(cell: &Cell) -> String {
    let s = match cell.style {
        Some(st) if st != 0 => format!(" s=\"{st}\""),
        _ => String::new(),
    };
    if cell.blank {
        return format!("<c r=\"{}\"{s}/>", cell.ref_);
    }
    if let Some(f) = &cell.formula {
        let v = cell.v.as_deref().unwrap_or("");
        return format!(
            "<c r=\"{}\"{s}><f>{}</f><v>{v}</v></c>",
            cell.ref_,
            xml_esc(f)
        );
    }
    let t = cell.t.as_deref().unwrap_or("");
    let v = cell.v.as_deref().unwrap_or("");
    if t == "inlineStr" {
        return format!(
            "<c r=\"{}\"{s} t=\"inlineStr\"><is><t xml:space=\"preserve\">{}</t></is></c>",
            cell.ref_,
            xml_esc(v)
        );
    }
    let ta = if !t.is_empty() {
        format!(" t=\"{t}\"")
    } else {
        String::new()
    };
    format!("<c r=\"{}\"{s}{ta}><v>{v}</v></c>", cell.ref_)
}

fn xml_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let allowed = c == '\t'
            || c == '\n'
            || c == '\r'
            || ('\u{20}'..='\u{D7FF}').contains(&c)
            || ('\u{E000}'..='\u{FFFD}').contains(&c)
            || ('\u{10000}'..='\u{10FFFF}').contains(&c);
        if !allowed {
            continue;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn truth(v: Option<&str>) -> bool {
    matches!(
        v.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn int_between(v: Option<&str>, min: u32, max: u32) -> Option<u32> {
    let v = v?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = v.parse::<u64>().ok()?;
    if n < u64::from(min) || n > u64::from(max) {
        return None;
    }
    Some(n as u32)
}

fn font_name(v: Option<&str>) -> String {
    let Some(v) = v else {
        return "Calibri".to_string();
    };
    if v.is_empty() {
        return "Calibri".to_string();
    }
    let filtered: String = v
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '_' | ' ' | '.' | '-'))
        .collect();
    if filtered.is_empty() {
        "Calibri".to_string()
    } else {
        filtered
    }
}

fn argb(v: Option<&str>) -> Option<String> {
    let v = v?;
    if v.is_empty() {
        return None;
    }
    let c = v.strip_prefix('#').unwrap_or(v);
    let is_hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    if c.len() == 6 && is_hex(c) {
        return Some(format!("FF{}", c.to_ascii_uppercase()));
    }
    if c.len() == 8 && is_hex(c) {
        return Some(c.to_ascii_uppercase());
    }
    None
}

fn is_number(v: &str) -> bool {
    let b = v.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let mut digits_before = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
        digits_before += 1;
    }
    let mut digits_after = 0;
    let mut saw_dot = false;
    if i < b.len() && b[i] == b'.' {
        saw_dot = true;
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits_after += 1;
        }
    }
    if digits_before == 0 && digits_after == 0 {
        return false;
    }
    if digits_before == 0 && !saw_dot {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let mut exp_digits = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            exp_digits += 1;
        }
        if exp_digits == 0 {
            return false;
        }
    }
    i == b.len()
}

fn valid_width(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    if i == b.len() {
        return true;
    }
    if b[i] != b'.' {
        return false;
    }
    i += 1;
    let frac_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    i > frac_start && i == b.len()
}

fn excel_serial(text: &str) -> Option<String> {
    let b = text.as_bytes();
    if b.len() < 10 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |slice: &[u8]| -> Option<i64> {
        if !slice.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let s = std::str::from_utf8(slice).ok()?;
        s.parse::<i64>().ok()
    };
    let y = digits(&b[0..4])?;
    let mo = digits(&b[5..7])?;
    let d = digits(&b[8..10])?;
    let mut h = 0i64;
    let mut mi = 0i64;
    let mut s = 0i64;
    if b.len() > 10 && (b[10] == b'T' || b[10] == b' ') && b.len() >= 16 && b[13] == b':' {
        if let (Some(hh), Some(mm)) = (digits(&b[11..13]), digits(&b[14..16])) {
            h = hh;
            mi = mm;
            if b.len() >= 19 && b[16] == b':' {
                if let Some(ss) = digits(&b[17..19]) {
                    s = ss;
                }
            }
        }
    }
    if !(1..=12).contains(&mo) {
        return None;
    }
    let year = munge_year(y);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let mdays: [i64; 12] = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d < 1 || d > mdays[(mo - 1) as usize] {
        return None;
    }
    if !(0..=23).contains(&h) || !(0..=59).contains(&mi) || !(0..=59).contains(&s) {
        return None;
    }
    let days = days_from_civil(year, mo, d);
    let epoch = days * 86_400 + h * 3_600 + mi * 60 + s;
    let serial = epoch as f64 / 86_400.0 + 25_569.0;
    let mut out = format!("{serial:.10}");
    while out.ends_with('0') {
        out.pop();
    }
    if out.ends_with('.') {
        out.pop();
    }
    Some(out)
}

fn munge_year(y: i64) -> i64 {
    // Mirror Time::Local's default year munging for 0..=9999.
    if y >= 1000 {
        y
    } else if y >= 100 {
        y + 1900
    } else if y >= 0 {
        if y > 50 {
            y + 1900
        } else {
            y + 2000
        }
    } else {
        y + 1900
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn split_ref(r: &str) -> Option<(u32, u32)> {
    let b = r.as_bytes();
    if b.is_empty() {
        return None;
    }
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_alphabetic() {
        i += 1;
    }
    if i == 0 || i > 3 || i == b.len() {
        return None;
    }
    let letters = &r[..i];
    let row_part = &r[i..];
    if !row_part.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut col = 0u32;
    for ch in letters.bytes() {
        let up = ch.to_ascii_uppercase();
        if !(b'A'..=b'Z').contains(&up) {
            return None;
        }
        col = col * 26 + u32::from(up - b'A' + 1);
    }
    if col < 1 || col > MAX_COLS {
        return None;
    }
    let row = row_part.parse::<u64>().ok()?;
    if row < 1 || row > u64::from(MAX_ROWS) {
        return None;
    }
    Some((col, row as u32))
}

fn is_a1_pattern(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && (b'A'..=b'Z').contains(&b[i]) {
        i += 1;
    }
    if i == 0 || i > 3 || i == b.len() {
        return false;
    }
    b[i..].iter().all(|c| c.is_ascii_digit())
}

fn num_to_col(mut n: u32) -> String {
    let mut s = String::new();
    while n > 0 {
        let r = (n - 1) % 26;
        s.insert(0, char::from(b'A' + r as u8));
        n = (n - 1) / 26;
    }
    s
}

// ── Content::Document filter ───────────────────────────────────────────────

struct ActiveDoc {
    format: String,
    writer: XlsxWriter,
}

/// Late filter for `<amin:document>`.
pub struct DocumentFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    mode: String,
    element_name: String,
    scope: SharedScope,
    cfg: BTreeMap<String, String>,
    attrs: BTreeMap<String, String>,
    doc: Option<ActiveDoc>,
    nested_doc: usize,
    text_ln: Option<String>,
    text: String,
}

impl DocumentFilter {
    /// Construct a document filter from its chain arguments.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        let element_name = args
            .element
            .clone()
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| "document".to_string());
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            mode: args.mode.clone(),
            element_name,
            scope: args.scope.clone(),
            cfg: args.cfg.clone(),
            attrs: BTreeMap::new(),
            doc: None,
            nested_doc: 0,
            text_ln: None,
            text: String::new(),
        }
    }

    fn open_document(&mut self, atts: &dyn Attributes) -> Result<(), SaxError> {
        let a = doc_attrs(atts);
        let mut format = a.get("format").cloned().unwrap_or_default();
        if format.is_empty() {
            format = infer_format(a.get("out").map(String::as_str));
        }
        if format.is_empty() {
            format = "xlsx".to_string();
        }
        self.attrs = a.clone();
        let meta = XlsxMeta {
            title: a.get("title").cloned(),
            author: a.get("author").cloned(),
            subject: a.get("subject").cloned(),
            keywords: a.get("keywords").cloned(),
            description: a.get("description").cloned(),
        };
        match writer_for(&format, meta) {
            Ok(mut writer) => {
                let canonical_fmt = canonical(&format);
                writer.start_document(&a);
                self.doc = Some(ActiveDoc {
                    format: canonical_fmt,
                    writer,
                });
                self.nested_doc = 0;
                self.text_ln = None;
                self.text.clear();
                Ok(())
            }
            Err(err) => self.emit_error(
                RC_CONTENT_FORMAT,
                "content_format",
                Some(&err),
                &format,
            ),
        }
    }

    fn close_document(&mut self) -> Result<(), SaxError> {
        let mut doc = self.doc.take();
        self.nested_doc = 0;
        self.text_ln = None;
        self.text.clear();

        let format = doc
            .as_ref()
            .map(|d| d.format.clone())
            .unwrap_or_else(|| "xlsx".to_string());
        let (bytes_opt, err_opt) = match doc.as_mut() {
            Some(d) => d.writer.finish(),
            None => (None, Some("no writer".to_string())),
        };
        let Some(bytes) = bytes_opt else {
            let msg = err_opt.unwrap_or_default();
            return self.emit_error(
                RC_CONTENT_BUILD,
                "content_build",
                Some(&msg),
                &format,
            );
        };

        let a = self.attrs.clone();
        let out = a
            .get("out")
            .cloned()
            .or_else(|| self.cfg.get("out").cloned());
        let root = a
            .get("root")
            .cloned()
            .or_else(|| self.cfg.get("root").cloned());

        let mut path: Option<String> = None;
        if let Some(out_s) = out.as_deref().filter(|s| !s.is_empty()) {
            if self.mode == "run" {
                let resolved = match confine_path(out_s, root.as_deref()) {
                    Ok(p) => p,
                    Err(perr) => {
                        return self.emit_error(
                            RC_CONTENT_DENIED,
                            "content_path",
                            Some(&perr),
                            &format,
                        );
                    }
                };
                if self.scope.borrow().seq == 0 {
                    return self.emit_error(
                        RC_CONTENT_DENIED,
                        "content_denied",
                        Some("run-mode amin:out write requires a zcap scope"),
                        &format,
                    );
                }
                if let Err(werr) = write_bytes(&resolved, &bytes) {
                    return self.emit_error(
                        RC_CONTENT_IO,
                        "content_io",
                        Some(&werr),
                        &format,
                    );
                }
                log_info(
                    &self.log,
                    &format!(
                        "[content/out] {resolved} <- {} bytes",
                        bytes.len()
                    ),
                );
            }
            path = Some(out_s.to_string());
        }

        let bctool_keys = ["bctool_path", "bctool-path", "bctool"];
        let slab_keys = ["slab_path", "slab-path", "slab"];
        let bctool_override =
            cfg_first(&self.cfg, &bctool_keys).or_else(|| cfg_first(&a, &bctool_keys));
        let slab_override =
            cfg_first(&self.cfg, &slab_keys).or_else(|| cfg_first(&a, &slab_keys));
        let Some((hash, size)) =
            bc_put(&bytes, bctool_override.as_deref(), slab_override.as_deref())
        else {
            return self.emit_error(
                RC_CONTENT_BUILD,
                "content_build",
                Some("failed to store the artifact"),
                &format,
            );
        };

        let mime = mime_for(&format);
        let (sheets, rows, cells) = match doc.as_ref() {
            Some(d) => (
                d.writer.sheet_count(),
                d.writer.stats().rows,
                d.writer.stats().cells,
            ),
            None => (0, 0, 0),
        };
        let sheets_s = sheets.to_string();
        let rows_s = rows.to_string();
        let cells_s = cells.to_string();
        emit_amin(
            &self.handler,
            "result",
            &[
                ("kind", "document"),
                ("format", format.as_str()),
                ("mime", mime),
                ("hash", hash.as_str()),
                ("size", size.as_str()),
                ("sheets", sheets_s.as_str()),
                ("rows", rows_s.as_str()),
                ("cells", cells_s.as_str()),
            ],
        )?;

        let mut obj: Vec<(&str, &str)> = vec![
            ("hash", hash.as_str()),
            ("size", size.as_str()),
            ("kind", "document"),
            ("mime", mime),
            ("format", format.as_str()),
            ("sheets", sheets_s.as_str()),
            ("rows", rows_s.as_str()),
            ("cells", cells_s.as_str()),
        ];
        if let Some(p) = path.as_deref() {
            if !p.is_empty() {
                obj.push(("path", p));
            }
        }
        obj.sort_by(|a, b| a.0.cmp(b.0));
        self.emit_bc_object(&obj)
    }

    fn emit_bc_object(&self, obj: &[(&str, &str)]) -> Result<(), SaxError> {
        let mut list = AttributeList::with_capacity(obj.len() + 1);
        list.push(Attribute {
            prefix: "xmlns".to_string(),
            local_name: "bc".to_string(),
            namespace_uri: String::new(),
            q_name: "xmlns:bc".to_string(),
            value: BC_NS.to_string(),
        });
        for (k, v) in obj {
            list.push(Attribute {
                prefix: "bc".to_string(),
                local_name: (*k).to_string(),
                namespace_uri: BC_NS.to_string(),
                q_name: format!("bc:{k}"),
                value: (*v).to_string(),
            });
        }
        fwd_start(&self.handler, BC_NS, "object", "bc:object", &list)?;
        fwd_end(&self.handler, BC_NS, "object", "bc:object")
    }

    fn emit_error(
        &self,
        rc: i32,
        exit_kind: &str,
        msg: Option<&str>,
        format: &str,
    ) -> Result<(), SaxError> {
        let msg = match msg {
            Some(m) if !m.is_empty() => m.to_string(),
            _ => "unsupported content format".to_string(),
        };
        log_error(&self.log, &format!("[content] {msg}"));
        let rc_s = rc.to_string();
        emit_amin(
            &self.handler,
            "result",
            &[
                ("kind", "error"),
                ("rc", rc_s.as_str()),
                ("exit_kind", exit_kind),
                ("msg", msg.as_str()),
                ("format", format),
            ],
        )
    }
}

impl Filter for DocumentFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.doc = None;
        self.nested_doc = 0;
        self.text_ln = None;
        self.text.clear();
        self.attrs.clear();
        if let Some(h) = &self.handler {
            return h.borrow_mut().start_document();
        }
        Ok(())
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if uri == AMIN_NS {
            if self.doc.is_none() && local_name == self.element_name {
                self.open_document(atts)?;
            } else if self.doc.is_some() {
                if local_name == self.element_name {
                    self.nested_doc += 1;
                }
                let attrs = doc_attrs(atts);
                let is_text = if let Some(doc) = &mut self.doc {
                    doc.writer.handle_start(local_name, &attrs);
                    doc.writer.is_text_element(local_name)
                } else {
                    false
                };
                if is_text {
                    self.text_ln = Some(local_name.to_string());
                    self.text.clear();
                }
            }
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.text_ln.is_some() && self.doc.is_some() {
            self.text.push_str(ch);
        }
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == AMIN_NS && self.doc.is_some() {
            if self.text_ln.as_deref() == Some(local_name) {
                let text = std::mem::take(&mut self.text);
                self.text_ln = None;
                if let Some(doc) = &mut self.doc {
                    doc.writer
                        .handle_text(local_name, &text, &BTreeMap::new());
                }
            }
            if let Some(doc) = &mut self.doc {
                doc.writer.handle_end(local_name);
            }
            if local_name == self.element_name {
                if self.nested_doc > 0 {
                    self.nested_doc -= 1;
                } else {
                    self.close_document()?;
                }
            }
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

fn doc_attrs(atts: &dyn Attributes) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for i in 0..atts.length() {
        let q = atts.q_name(i);
        if q == "xmlns" || q.starts_with("xmlns:") {
            continue;
        }
        let mut ln = atts.local_name(i).to_string();
        if ln.is_empty() {
            // Fallback for a Clark-style key: strip a leading `{uri}`.
            if let Some(end) = q.rfind('}') {
                ln = q[end + 1..].to_string();
            }
        }
        if ln.is_empty() || ln == "xmlns" {
            continue;
        }
        out.insert(ln, atts.value(i).to_string());
    }
    out
}

fn infer_format(out: Option<&str>) -> String {
    let Some(out) = out else {
        return String::new();
    };
    let Some(idx) = out.rfind('.') else {
        return String::new();
    };
    let ext = &out[idx + 1..];
    if !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        ext.to_string()
    } else {
        String::new()
    }
}

fn cfg_first(cfg: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = cfg.get(*k) {
            if !v.is_empty() {
                return Some(v.clone());
            }
        }
    }
    None
}

fn bc_put(
    bytes: &[u8],
    bctool_override: Option<&str>,
    slab_override: Option<&str>,
) -> Option<(String, String)> {
    let bctool = bctool_path(bctool_override);
    if !bctool.is_empty() && cmd_exists(&bctool) {
        let slab = match slab_override {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => default_slab().display().to_string(),
        };
        let args = vec!["put".to_string(), "--slab".to_string(), slab];
        let out = run_tool(&bctool, &args, Some(bytes));
        if out.ok {
            let stdout = out.text();
            let mut hash: Option<String> = None;
            let mut size: Option<String> = None;
            for line in stdout.split('\n') {
                let mut parts = line.splitn(2, '\t');
                let k = parts.next().unwrap_or("");
                let Some(v) = parts.next() else { continue };
                match k {
                    "hash" => hash = Some(v.to_string()),
                    "size" => size = Some(v.to_string()),
                    _ => {}
                }
            }
            return match hash {
                Some(h) if h.len() == 64 => Some((
                    h,
                    size.unwrap_or_else(|| bytes.len().to_string()),
                )),
                _ => None,
            };
        }
    }
    let hash = blake3::hash(bytes).to_hex().to_string();
    Some((hash, bytes.len().to_string()))
}

fn rel2abs(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "/".to_string());
        format!("{cwd}/{path}")
    }
}

fn collapse(path: &str) -> String {
    let mut keep: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            keep.pop();
            continue;
        }
        keep.push(seg);
    }
    if keep.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", keep.join("/"))
    }
}

fn perl_dirname(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => trimmed[..i].to_string(),
        None => ".".to_string(),
    }
}

fn confine_path(out: &str, root: Option<&str>) -> Result<String, String> {
    if out.is_empty() {
        return Err("amin:out is empty".to_string());
    }
    if out.contains('\0') {
        return Err("amin:out contains a NUL byte".to_string());
    }
    let base_raw = match root {
        Some(r) if !r.is_empty() => r.to_string(),
        _ => ".".to_string(),
    };
    let base_abs = rel2abs(&base_raw);
    let base = collapse(&base_abs);
    if !Path::new(&base).is_dir() {
        return Err(format!("amin:root '{base}' does not exist"));
    }
    let base_real = fs::canonicalize(&base)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| base.clone());
    let target = if out.starts_with('/') {
        collapse(out)
    } else {
        collapse(&format!("{base_real}/{out}"))
    };
    let prefix = format!("{base_real}/");
    if !(target != base_real && target.starts_with(&prefix)) {
        return Err(format!(
            "amin:out '{out}' escapes amin:root '{base_real}'"
        ));
    }
    if Path::new(&target).symlink_metadata().is_ok() {
        let Some(real) = fs::canonicalize(&target)
            .ok()
            .map(|p| p.display().to_string())
        else {
            return Err(format!(
                "amin:out '{out}' resolves outside amin:root"
            ));
        };
        if !real.starts_with(&prefix) {
            return Err(format!(
                "amin:out '{out}' resolves outside amin:root"
            ));
        }
        if !Path::new(&real).is_file() {
            return Err(format!("amin:out '{out}' is not a regular file"));
        }
        return Ok(real);
    }
    let mut dir = perl_dirname(&target);
    while !Path::new(&dir).is_dir() {
        let up = perl_dirname(&dir);
        if up == dir {
            break;
        }
        dir = up;
    }
    if Path::new(&dir).is_dir() {
        let real = fs::canonicalize(&dir)
            .ok()
            .map(|p| p.display().to_string());
        let ok = match &real {
            Some(r) => r == &base_real || r.starts_with(&prefix),
            None => false,
        };
        if !ok {
            return Err(format!(
                "amin:out '{out}' resolves outside amin:root"
            ));
        }
    }
    Ok(target)
}

fn write_bytes(path: &str, bytes: &[u8]) -> Result<(), String> {
    let dir = perl_dirname(path);
    if !Path::new(&dir).is_dir() {
        if let Err(e) = fs::create_dir_all(&dir) {
            if !Path::new(&dir).is_dir() {
                return Err(format!("cannot create {dir}: {e}"));
            }
        }
        if !Path::new(&dir).is_dir() {
            return Err(format!("cannot create {dir}: "));
        }
    }
    let result = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut f = fs::File::create(path)?;
        f.write_all(bytes)?;
        f.flush()?;
        Ok(())
    })();
    result.map_err(|e| format!("cannot write {path}: {e}"))
}

// ── registration ───────────────────────────────────────────────────────────

/// Register the content document filter (`Amin::Content::Document`).
pub fn register(reg: &mut Registry) {
    reg.register(
        "Amin::Content::Document",
        Some(""),
        Box::new(|args| Box::new(DocumentFilter::new(&args))),
    );
}
