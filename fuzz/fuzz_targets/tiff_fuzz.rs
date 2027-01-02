#![no_main]

//! A TIFF file to send, as the engine reads it from a path it was given: untrusted bytes. The
//! reader must never panic or read outside the file, and refuse what it does not take with a
//! reason. Every page it accepts must either prepare cleanly for the negotiation the control byte
//! picks or be refused; a prepared page must decode to the lines it claims, and written into a file
//! of our own it must read back as the same page.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::t30::{Coding, Negotiated, SignallingRate};
use siphon_rtp_fax::t4::{PageDecoder, MAX_PAGE_LINES};
use siphon_rtp_fax::tiff::{
    Document, FaxQuality, PagePreparer, TiffWriter, WrittenPage, MAX_PAGES, PAGE_WIDTH,
};

/// Pages prepared per input, to bound the work one input costs.
const PAGES_PREPARED: usize = 2;

fuzz_target!(|data: &[u8]| {
    let Some((&control, file)) = data.split_first() else {
        return;
    };
    let Ok(document) = Document::parse(file) else {
        return;
    };
    let pages = document.pages();
    assert!(!pages.is_empty() && pages.len() <= MAX_PAGES);
    let coding = match control % 3 {
        0 => Coding::Mh,
        1 => Coding::Mr,
        _ => Coding::Mmr,
    };
    let negotiated = Negotiated {
        rate: SignallingRate::V17At14400,
        fine: control & 0x04 != 0,
        coding,
        ecm_frame_size: (coding == Coding::Mmr || control & 0x08 != 0).then_some(256),
        recording_length: 0,
        minimum_scan_line_ms: if control & 0x10 != 0 { 10 } else { 0 },
        remote_ident: None,
    };
    let mut preparer = PagePreparer::new().expect("the page width is T.4's");
    let mut prepared = Vec::new();
    for page in pages.iter().take(PAGES_PREPARED) {
        assert_eq!(page.width, PAGE_WIDTH);
        assert!(page.lines >= 1 && page.lines <= MAX_PAGE_LINES);
        assert!(!document.strip(page).is_empty());
        let Ok(result) = preparer.prepare(&document, page, &negotiated, &mut prepared) else {
            continue;
        };
        let mut decoder = PageDecoder::new(coding, PAGE_WIDTH).expect("the page width is T.4's");
        decoder
            .push(&prepared, &mut |_| {})
            .expect("our own coding decodes");
        let stats = decoder.finish(&mut |_| {}).expect("our own coding decodes");
        assert_eq!(stats.lines, result.lines);
        assert_eq!(stats.bad_lines, 0);
        assert!(stats.terminated);

        let mut written = Vec::new();
        let mut writer = TiffWriter::new(&mut written);
        writer
            .add_page(
                &mut written,
                &WrittenPage {
                    coding,
                    fine: negotiated.fine,
                    width: PAGE_WIDTH,
                    lines: result.lines,
                    data: &prepared,
                    quality: FaxQuality::default(),
                },
            )
            .expect("a prepared page fits a file");
        let again = Document::parse(&written).expect("our own file reads");
        let page = &again.pages()[0];
        assert_eq!(page.coding, coding);
        assert_eq!(page.fine, negotiated.fine);
        assert_eq!(page.lines, result.lines);
        assert_eq!(again.strip(page), prepared.as_slice());
    }
});
