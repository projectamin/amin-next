use std::collections::BTreeMap;

use amin_machine::content::{mime_for, writer_for, OoxmlPackage, XlsxMeta, XlsxWriter};

fn a(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn build_workbook() -> XlsxWriter {
    let mut w = writer_for(
        "xlsx",
        XlsxMeta {
            title: Some("Report".to_string()),
            author: Some("Amin".to_string()),
            ..XlsxMeta::default()
        },
    )
    .unwrap();
    w.start_document(&a(&[("subject", "unit")]));
    w.handle_start(
        "style",
        &a(&[
            ("id", "hdr"),
            ("bold", "1"),
            ("fill", "#DDEEFF"),
            ("align", "center"),
        ]),
    );
    w.handle_start(
        "sheet",
        &a(&[("name", "Data"), ("tab-color", "#00AA00")]),
    );
    w.handle_start("column", &a(&[("index", "1"), ("width", "24")]));
    w.handle_start("row", &a(&[("r", "1")]));
    for (r, text) in [("A1", "Name"), ("B1", "Value")] {
        w.handle_start(
            "cell",
            &a(&[("ref", r), ("type", "string"), ("style", "hdr")]),
        );
        w.handle_text("cell", text, &BTreeMap::new());
        w.handle_end("cell");
    }
    w.handle_end("row");
    w.handle_start("row", &a(&[("r", "2")]));
    w.handle_start("cell", &a(&[("ref", "A2"), ("type", "string")]));
    w.handle_text("cell", "alpha", &BTreeMap::new());
    w.handle_end("cell");
    w.handle_start("cell", &a(&[("ref", "B2"), ("type", "number")]));
    w.handle_text("cell", "12.5", &BTreeMap::new());
    w.handle_end("cell");
    w.handle_end("row");
    w.handle_start("row", &a(&[("r", "3")]));
    w.handle_start("cell", &a(&[("ref", "A3"), ("type", "date")]));
    w.handle_text("cell", "2026-11-17", &BTreeMap::new());
    w.handle_end("cell");
    w.handle_start("cell", &a(&[("ref", "B3"), ("type", "bool")]));
    w.handle_text("cell", "true", &BTreeMap::new());
    w.handle_end("cell");
    w.handle_end("row");
    w.handle_start("row", &a(&[("r", "4")]));
    w.handle_start("cell", &a(&[("ref", "A4"), ("type", "formula")]));
    w.handle_text("cell", "=SUM(B2:B2)", &BTreeMap::new());
    w.handle_end("cell");
    w.handle_start("cell", &a(&[("ref", "B4"), ("type", "blank")]));
    w.handle_end("cell");
    w.handle_end("row");
    w.handle_start("freeze", &a(&[("ref", "A2")]));
    w.handle_start("autofilter", &a(&[("ref", "A1:B4")]));
    w.handle_start("merge", &a(&[("ref", "A6:B6")]));
    w.handle_end("sheet");
    w.handle_start("sheet", &a(&[("name", "Notes")]));
    w.handle_start("row", &BTreeMap::new());
    w.handle_start("cell", &a(&[("type", "string")]));
    w.handle_text("cell", "n", &BTreeMap::new());
    w.handle_end("cell");
    w.handle_end("row");
    w.handle_end("sheet");
    w
}

#[test]
fn xlsx_writer_matches_perl_bytes_and_hash() {
    let mut w = build_workbook();
    assert_eq!(w.sheet_count(), 2);
    assert_eq!(w.stats().cells, 9);
    let bytes = w.finish_result().expect("build");
    // Same workbook built by Amin::Content::XLSX::Writer in Perl.
    assert_eq!(bytes.len(), 3820);
    assert_eq!(
        blake3::hash(&bytes).to_hex().as_str(),
        "1d1f3dfb046b881fa25a1f578462bf0917dbae44b2c23d40e7bec2df3ecdb9fe"
    );
    assert_eq!(
        mime_for("EXCEL"),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    );
    assert_eq!(mime_for("pdf"), "application/octet-stream");
}

#[test]
fn xlsx_grammar_failures_match_perl() {
    let mut w = XlsxWriter::new();
    w.handle_start("sheet", &a(&[("name", "A")]));
    w.handle_end("sheet");
    w.handle_start("sheet", &a(&[("name", "A")]));
    w.finish();
    assert_eq!(w.error(), Some("duplicate sheet name 'A'"));

    let mut w = XlsxWriter::new();
    w.handle_start("sheet", &a(&[("name", "A")]));
    w.handle_start("row", &BTreeMap::new());
    w.handle_start("cell", &a(&[("type", "number")]));
    w.handle_text("cell", "not-a-number", &BTreeMap::new());
    w.handle_end("cell");
    w.handle_end("row");
    w.handle_end("sheet");
    let err = w.finish().1.unwrap();
    assert!(err.contains("invalid number"), "{err}");
    assert!(err.contains("cell A1"), "{err}");
}

#[test]
fn ooxml_package_is_deterministic_and_compressed() {
    let mut p = OoxmlPackage::new();
    p.add_part("b.xml", b"<b>hello</b>".repeat(20)).unwrap();
    p.add_part("a.xml", b"tiny").unwrap();
    let one = p.finish();
    let two = p.finish();
    assert_eq!(one, two);
    assert_eq!(p.part_names(), vec!["a.xml", "b.xml"]);
    // b.xml is compressed (method 8), a.xml stays stored (method 0).
    assert_eq!(&one[0..4], b"PK\x03\x04");
    assert_eq!(u16::from_le_bytes([one[8], one[9]]), 0);
    // Locate b.xml local header by scanning for its name.
    let pos = one.windows(5).position(|w| w == b"b.xml").unwrap();
    let method = u16::from_le_bytes([one[pos - 22], one[pos - 21]]);
    assert_eq!(method, 8);
}
