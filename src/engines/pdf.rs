//! Report → PDF rendering.
//!
//! The HTML report stays the rich preview and prints from the browser; this module produces a
//! portable file for automation (attach to a ticket, mail it, archive it). The architecture
//! diagram is deliberately not embedded: the diagram SVG carries text, resolving that text needs
//! system fonts, and the slim runtime image has none. The HTML report remains the only rendering
//! that inlines the DFD.
//!
//! Text is measured with the standard Helvetica AFM advance widths rather than a library text
//! shaper, so the layout is deterministic and needs no font files. A small safety factor keeps a
//! measurement error from pushing a line past the right margin.

use printpdf::{
    BuiltinFont, Color, Mm, Op, PdfDocument, PdfPage, PdfSaveOptions, Point, Pt, Rgb, TextItem,
};

/// A piece of report content, independent of whether it came from Markdown or the HTML report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// Heading level 1–3 with its text.
    Heading(u8, String),
    Bullet(String),
    Paragraph(String),
    /// A statement about the rendering itself, shown muted.
    Note(String),
}

/// A4 in points.
const PAGE_WIDTH: f32 = 595.276;
const PAGE_HEIGHT: f32 = 841.89;
/// 18 mm margin on every side.
const MARGIN: f32 = 51.02;
const CONTENT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;
const BODY_SIZE: f32 = 9.5;
const LEADING: f32 = 1.45;
const BULLET_INDENT: f32 = 14.0;
const MM_PER_PT: f32 = 25.4 / 72.0;
/// Guards against a font-metric measurement being a hair optimistic.
const SAFETY: f32 = 1.02;

const INK: (f32, f32, f32) = (0.078, 0.11, 0.17);
const MUTED: (f32, f32, f32) = (0.42, 0.46, 0.52);

/// Standard Helvetica advance widths in 1/1000 em, ASCII 32..=126.
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278,
    278, // space..'/'
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, // '0'..'9'
    278, 278, 584, 584, 584, 556,  // ':'..'?'
    1015, // '@'
    667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667,
    611, 722, 667, 944, 667, 667, 611, // 'A'..'Z'
    278, 278, 278, 469, 556, 333, // '['..'`'
    556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
    278, 556, 500, 722, 500, 500, 500, // 'a'..'z'
    334, 260, 334, 584, // '{'..'~'
];

/// Standard Helvetica-Bold advance widths in 1/1000 em, ASCII 32..=126.
const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278,
    278, // space..'/'
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, // '0'..'9'
    333, 333, 584, 584, 584, 611, // ':'..'?'
    975, // '@'
    722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667,
    611, 722, 667, 944, 667, 667, 611, // 'A'..'Z'
    333, 278, 333, 584, 556, 333, // '['..'`'
    556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556,
    333, 611, 556, 778, 556, 556, 500, // 'a'..'z'
    389, 280, 389, 584, // '{'..'~'
];

fn mm(points: f32) -> Mm {
    Mm(points * MM_PER_PT)
}

fn advance_units(text: &str, bold: bool) -> u32 {
    let table = if bold { &HELVETICA_BOLD } else { &HELVETICA };
    text.chars()
        .map(|ch| {
            let code = ch as u32;
            if (32..=126).contains(&code) {
                u32::from(table[(code - 32) as usize])
            } else {
                // Non-ASCII falls back to the average Latin advance rather than zero.
                556
            }
        })
        .sum()
}

/// Rendered width of `text` in points.
pub fn text_width(text: &str, size: f32, bold: bool) -> f32 {
    advance_units(text, bold) as f32 * size / 1000.0 * SAFETY
}

/// Split `text` into lines that each fit `max_width`. A single word wider than the column is
/// broken mid-word rather than allowed to overflow.
fn wrap(text: &str, size: f32, bold: bool, max_width: f32) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let candidate = if current.is_empty() {
            word.to_string()
        } else {
            format!("{current} {word}")
        };
        if text_width(&candidate, size, bold) <= max_width {
            current = candidate;
            continue;
        }
        if !current.is_empty() {
            lines.push(std::mem::take(&mut current));
        }
        if text_width(word, size, bold) <= max_width {
            current = word.to_string();
            continue;
        }
        let mut chunk = String::new();
        for ch in word.chars() {
            let candidate = format!("{chunk}{ch}");
            if !chunk.is_empty() && text_width(&candidate, size, bold) > max_width {
                lines.push(std::mem::take(&mut chunk));
            }
            chunk.push(ch);
        }
        current = chunk;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[derive(Debug, Clone)]
struct Placed {
    text: String,
    x: f32,
    y: f32,
    size: f32,
    bold: bool,
    color: (f32, f32, f32),
}

fn font_for(bold: bool) -> BuiltinFont {
    if bold {
        BuiltinFont::HelveticaBold
    } else {
        BuiltinFont::Helvetica
    }
}

/// Break blocks into pages of positioned lines.
fn layout(blocks: &[Block], first_page_top: f32) -> Vec<Vec<Placed>> {
    let mut pages: Vec<Vec<Placed>> = vec![Vec::new()];
    let mut y = first_page_top;
    let bottom = MARGIN;

    for block in blocks {
        let (size, bold, color, indent, space_before, space_after, text) = match block {
            Block::Heading(1, text) => (18.0, true, INK, 0.0, 0.0, 10.0, text.as_str()),
            Block::Heading(2, text) => (13.0, true, INK, 0.0, 16.0, 7.0, text.as_str()),
            Block::Heading(_, text) => (11.0, true, MUTED, 0.0, 11.0, 5.0, text.as_str()),
            Block::Bullet(text) => (
                BODY_SIZE,
                false,
                INK,
                BULLET_INDENT,
                0.0,
                3.0,
                text.as_str(),
            ),
            Block::Paragraph(text) => (BODY_SIZE, false, INK, 0.0, 0.0, 7.0, text.as_str()),
            Block::Note(text) => (BODY_SIZE - 0.5, false, MUTED, 0.0, 4.0, 8.0, text.as_str()),
        };

        let is_bullet = matches!(block, Block::Bullet(_));
        let width = CONTENT_WIDTH - indent;
        let content = if is_bullet {
            format!("-  {text}")
        } else {
            text.to_string()
        };
        let lines = wrap(&content, size, bold, width);
        let line_height = size * LEADING;

        y -= space_before;
        // Keep a heading with at least its first line rather than orphaning it at a page break.
        let needed = line_height + space_after;
        if y - needed < bottom && !pages.last().is_some_and(|page| page.is_empty()) {
            pages.push(Vec::new());
            y = PAGE_HEIGHT - MARGIN;
        }

        for line in lines {
            if y - line_height < bottom {
                pages.push(Vec::new());
                y = PAGE_HEIGHT - MARGIN;
            }
            y -= line_height;
            pages
                .last_mut()
                .expect("a page always exists")
                .push(Placed {
                    text: line,
                    x: MARGIN + indent,
                    y,
                    size,
                    bold,
                    color,
                });
        }
        y -= space_after;
    }
    pages
}

fn page_ops(page: &[Placed], footer: &str) -> Vec<Op> {
    let mut ops = vec![Op::StartTextSection];
    for line in page {
        if line.text.is_empty() {
            continue;
        }
        ops.push(Op::SetFontSizeBuiltinFont {
            size: Pt(line.size),
            font: font_for(line.bold),
        });
        ops.push(Op::SetFillColor {
            col: Color::Rgb(Rgb {
                r: line.color.0,
                g: line.color.1,
                b: line.color.2,
                icc_profile: None,
            }),
        });
        ops.push(Op::SetTextCursor {
            pos: Point::new(mm(line.x), mm(line.y)),
        });
        ops.push(Op::WriteTextBuiltinFont {
            items: vec![TextItem::Text(line.text.clone())],
            font: font_for(line.bold),
        });
    }
    ops.push(Op::SetFontSizeBuiltinFont {
        size: Pt(8.0),
        font: BuiltinFont::Helvetica,
    });
    ops.push(Op::SetFillColor {
        col: Color::Rgb(Rgb {
            r: MUTED.0,
            g: MUTED.1,
            b: MUTED.2,
            icc_profile: None,
        }),
    });
    ops.push(Op::SetTextCursor {
        pos: Point::new(mm(MARGIN), mm(MARGIN - 24.0)),
    });
    ops.push(Op::WriteTextBuiltinFont {
        items: vec![TextItem::Text(footer.to_string())],
        font: BuiltinFont::Helvetica,
    });
    ops.push(Op::EndTextSection);
    ops
}

/// Render blocks to PDF bytes. `title` sets the document title metadata and the running footer.
pub fn render_blocks(blocks: &[Block], title: &str, subtitle: &str) -> Vec<u8> {
    let mut content = Vec::with_capacity(blocks.len() + 2);
    content.push(Block::Heading(1, title.to_string()));
    if !subtitle.trim().is_empty() {
        content.push(Block::Note(subtitle.to_string()));
    }
    content.extend(blocks.iter().cloned());

    let pages = layout(&content, PAGE_HEIGHT - MARGIN);
    let total = pages.len();
    let pdf_pages: Vec<PdfPage> = pages
        .iter()
        .enumerate()
        .map(|(index, page)| {
            let footer = format!("{title} — page {} of {total}", index + 1);
            PdfPage::new(Mm(210.0), Mm(297.0), page_ops(page, &footer))
        })
        .collect();

    let mut warnings = Vec::new();
    PdfDocument::new(title)
        .with_pages(pdf_pages)
        .save(&PdfSaveOptions::default(), &mut warnings)
}

/// Blocks from the report Markdown. The built-in templates only use `#`/`##`/`###`, `-` bullets
/// and plain paragraphs, so that is the whole supported subset.
pub fn blocks_from_markdown(source: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("### ") {
            blocks.push(Block::Heading(3, rest.trim().to_string()));
        } else if let Some(rest) = line.strip_prefix("## ") {
            blocks.push(Block::Heading(2, rest.trim().to_string()));
        } else if let Some(rest) = line.strip_prefix("# ") {
            blocks.push(Block::Heading(1, rest.trim().to_string()));
        } else if let Some(rest) = line.strip_prefix("- ") {
            blocks.push(Block::Bullet(rest.trim().to_string()));
        } else {
            blocks.push(Block::Paragraph(line.to_string()));
        }
    }
    blocks
}

/// Blocks from the generated HTML report. Only the block tags the built-in templates emit are
/// recognised; `<head>`, `<style>`, `<script>` and `<svg>` are skipped, and a skipped diagram
/// leaves an explicit note so the PDF does not silently look complete.
pub fn blocks_from_html(source: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut open: Option<(u8, String)> = None;
    let mut skip = 0usize;
    let mut diagram_skipped = false;
    let mut rest = source;

    let flush = |blocks: &mut Vec<Block>, open: &mut Option<(u8, String)>| {
        if let Some((kind, text)) = open.take() {
            let text = clean_text(&text);
            if !text.is_empty() {
                blocks.push(match kind {
                    1..=3 => Block::Heading(kind, text),
                    0 => Block::Bullet(text),
                    _ => Block::Paragraph(text),
                });
            }
        }
    };

    while let Some(start) = rest.find('<') {
        let text = &rest[..start];
        if skip == 0 {
            if let Some((_, buffer)) = open.as_mut() {
                buffer.push_str(text);
            }
        }
        let Some(end) = rest[start..].find('>') else {
            break;
        };
        let tag = rest[start + 1..start + end].trim();
        let closing = tag.starts_with('/');
        let name = tag
            .trim_start_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match name.as_str() {
            "head" | "style" | "script" | "svg" => {
                if closing {
                    skip = skip.saturating_sub(1);
                    if name == "svg" && skip == 0 {
                        diagram_skipped = true;
                    }
                } else {
                    skip += 1;
                }
            }
            "h1" | "h2" | "h3" | "p" | "li" if skip == 0 => {
                if closing {
                    flush(&mut blocks, &mut open);
                } else {
                    flush(&mut blocks, &mut open);
                    open = Some((
                        match name.as_str() {
                            "h1" => 1,
                            "h2" => 2,
                            "h3" => 3,
                            "li" => 0,
                            _ => 9,
                        },
                        String::new(),
                    ));
                }
            }
            _ => {}
        }
        rest = &rest[start + end + 1..];
    }
    flush(&mut blocks, &mut open);
    if diagram_skipped {
        blocks.push(Block::Note(
            "The architecture diagram is available in the HTML report; this PDF renders text only."
                .into(),
        ));
    }
    blocks
}

fn clean_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    let out = out
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content_width_check(blocks: &[Block]) {
        for (index, page) in layout(blocks, PAGE_HEIGHT - MARGIN).iter().enumerate() {
            for line in page {
                let width = text_width(&line.text, line.size, line.bold);
                assert!(
                    width <= CONTENT_WIDTH + 0.5,
                    "page {index} line {:?} is {width}pt wide, over the {CONTENT_WIDTH}pt column",
                    line.text
                );
                assert!(
                    line.x >= MARGIN - 0.01,
                    "line starts left of the margin: {:?}",
                    line.text
                );
            }
        }
    }

    #[test]
    fn parses_the_report_markdown_subset() {
        let blocks = blocks_from_markdown(
            "# Title\n\n## Section\n\nSome prose here.\n\n### Nested\n\n- first item\n- second item\n",
        );
        assert_eq!(
            blocks,
            vec![
                Block::Heading(1, "Title".into()),
                Block::Heading(2, "Section".into()),
                Block::Paragraph("Some prose here.".into()),
                Block::Heading(3, "Nested".into()),
                Block::Bullet("first item".into()),
                Block::Bullet("second item".into()),
            ]
        );
    }

    #[test]
    fn extracts_report_html_and_skips_head_styles_and_the_diagram() {
        let html = r#"<!DOCTYPE html><html><head><title>x</title>
            <style>body { color: red; }</style></head>
            <body><main><h1>Technical Report</h1>
            <p class="meta">Checkout API · revision r1</p>
            <h2>Analysis</h2><ul><li>Rule Pack: core@1.0.0</li></ul>
            <svg><text>Diagram label</text></svg>
            <h2>Threats</h2><p>None</p></main></body></html>"#;
        let blocks = blocks_from_html(html);
        assert_eq!(blocks[0], Block::Heading(1, "Technical Report".into()));
        assert_eq!(
            blocks[1],
            Block::Paragraph("Checkout API · revision r1".into())
        );
        assert!(blocks.contains(&Block::Heading(2, "Analysis".into())));
        assert!(blocks.contains(&Block::Bullet("Rule Pack: core@1.0.0".into())));
        assert!(blocks.contains(&Block::Paragraph("None".into())));
        // Nothing from <head>, <style> or <svg> leaks into the text.
        let joined = format!("{blocks:?}");
        assert!(!joined.contains("color: red"), "{joined}");
        assert!(!joined.contains("Diagram label"), "{joined}");
        assert!(!joined.contains("<title>"), "{joined}");
        assert!(
            blocks
                .iter()
                .any(|block| matches!(block, Block::Note(text) if text.contains("text only"))),
            "{blocks:?}"
        );
    }

    #[test]
    fn decodes_entities_and_collapses_whitespace() {
        assert_eq!(
            clean_text("Risk &amp; Control\n   over   two lines"),
            "Risk & Control over two lines"
        );
        assert_eq!(clean_text("<strong>Bold</strong> tail"), "Bold tail");
    }

    #[test]
    fn wraps_long_prose_without_overflowing_the_column() {
        let long =
            "The platform records every security conclusion with the evidence that supports it, \
                    and a candidate remains a candidate until a human reviews it and decides. "
                .repeat(6);
        content_width_check(&[Block::Paragraph(long.clone())]);
        content_width_check(&[Block::Heading(1, long.clone())]);
        content_width_check(&[Block::Bullet(long.clone())]);
        content_width_check(&[Block::Note(long)]);
    }

    #[test]
    fn breaks_a_word_wider_than_the_column() {
        let word = "W".repeat(400);
        let lines = wrap(&word, BODY_SIZE, false, CONTENT_WIDTH);
        assert!(lines.len() > 1, "a single over-wide word must be broken");
        for line in &lines {
            assert!(text_width(line, BODY_SIZE, false) <= CONTENT_WIDTH + 0.5);
        }
    }

    #[test]
    fn paginates_and_never_leaves_content_off_page() {
        let blocks: Vec<Block> = (0..400)
            .map(|index| Block::Paragraph(format!("Paragraph number {index} with a little prose.")))
            .collect();
        let pages = layout(&blocks, PAGE_HEIGHT - MARGIN);
        assert!(
            pages.len() > 1,
            "400 paragraphs must span more than one page"
        );
        let placed: usize = pages.iter().map(Vec::len).sum();
        assert_eq!(placed, 400);
        for page in &pages {
            for line in page {
                assert!(line.y >= MARGIN, "content rendered below the bottom margin");
                assert!(line.y <= PAGE_HEIGHT - MARGIN + 0.01);
            }
        }
    }

    #[test]
    fn produces_a_valid_pdf_header_and_trailer() {
        let bytes = render_blocks(
            &blocks_from_markdown("# Technical Threat Model Report\n\n## Model\nCheckout API\n"),
            "Technical Threat Model Report",
            "Checkout API",
        );
        assert!(bytes.starts_with(b"%PDF-"), "missing PDF header");
        assert!(
            bytes.windows(5).any(|window| window == b"%%EOF"),
            "missing PDF trailer"
        );
        assert!(
            bytes.len() > 1_000,
            "pdf looks empty: {} bytes",
            bytes.len()
        );
    }

    #[test]
    fn rendered_pdf_parses_back_with_one_page_per_layout_page() {
        // Header and trailer bytes alone do not prove the object graph is well formed, so read the
        // output back with a real parser and check the page count against the layout.
        let blocks: Vec<Block> = (0..300)
            .map(|index| Block::Paragraph(format!("Paragraph {index} with a little prose.")))
            .collect();
        let mut content = vec![Block::Heading(1, "Technical Report".into())];
        content.extend(blocks.iter().cloned());
        let expected = layout(&content, PAGE_HEIGHT - MARGIN).len();
        assert!(expected > 1, "the fixture should span several pages");

        let bytes = render_blocks(&blocks, "Technical Report", "");
        let mut warnings = Vec::new();
        let parsed = printpdf::PdfDocument::parse(
            &bytes,
            &printpdf::PdfParseOptions::default(),
            &mut warnings,
        )
        .expect("renderer output must parse back as a PDF");
        assert_eq!(
            parsed.pages.len(),
            expected,
            "page count drifted from the layout"
        );
    }

    #[test]
    fn renders_an_empty_report_without_panicking() {
        let bytes = render_blocks(&[], "Empty", "");
        assert!(bytes.starts_with(b"%PDF-"));
    }
}
