use serde_json::Value;

use crate::canonical::{CanonicalBoundary, CanonicalElement, CanonicalFlow, CanonicalModel};
use crate::error::{AppError, AppResult};

const INK: &str = "#141c2b";
const MUTE: &str = "#4e5a68";
const RULE: &str = "#aeb8c4";
const OXIDE: &str = "#6f2a1f";
const PATINA: &str = "#1d585c";
const SHEET: &str = "#eef1f4";
const FILL: &str = "#ffffff";
const QUEUE_FILL: &str = "#f4f7f8";
const PAD: f64 = 48.0;
const ELEMENT_W: f64 = 180.0;
const ELEMENT_H: f64 = 72.0;
const TEXT_W: f64 = 220.0;
const TEXT_H: f64 = 100.0;
const BOX_W: f64 = 480.0;
const BOX_H: f64 = 280.0;
const LINE_W: f64 = 520.0;
const LINE_H: f64 = 120.0;

#[derive(Clone, Copy)]
struct Rect {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

#[derive(Clone, Copy)]
struct Point {
    x: f64,
    y: f64,
}

#[derive(Clone, Copy)]
struct Handle {
    side: &'static str,
    offset: f64,
}

pub fn render_svg(model: &CanonicalModel) -> String {
    let elements: Vec<(&CanonicalElement, Rect)> = model
        .elements
        .iter()
        .map(|el| (el, element_rect(el)))
        .collect();
    let boundaries: Vec<(&CanonicalBoundary, Rect)> = model
        .boundaries
        .iter()
        .map(|b| (b, boundary_rect(b)))
        .collect();
    if elements.is_empty() && boundaries.is_empty() {
        return empty_svg();
    }

    let by_id: std::collections::HashMap<&str, Rect> = elements
        .iter()
        .map(|(el, rect)| (el.id.as_str(), *rect))
        .collect();

    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let mut expand = |x: f64, y: f64| {
        min_x = min_x.min(x);
        min_y = min_y.min(y);
        max_x = max_x.max(x);
        max_y = max_y.max(y);
    };
    for (_, rect) in &elements {
        expand(rect.x, rect.y);
        expand(rect.x + rect.w, rect.y + rect.h);
    }
    for (_, rect) in &boundaries {
        expand(rect.x, rect.y);
        expand(rect.x + rect.w, rect.y + rect.h);
    }
    let drawn_flows: Vec<(&CanonicalFlow, Vec<Point>, bool)> = model
        .flows
        .iter()
        .filter_map(|flow| {
            let source = *by_id.get(flow.source_id.as_str())?;
            let target = *by_id.get(flow.target_id.as_str())?;
            let points = flow_points(flow, source, target);
            for p in &points {
                expand(p.x, p.y);
            }
            Some((flow, points, is_crossing(&flow.properties)))
        })
        .collect();
    if !min_x.is_finite() {
        return empty_svg();
    }

    let x0 = min_x - PAD;
    let y0 = min_y - PAD;
    let width = (max_x - min_x) + PAD * 2.0;
    let height = (max_y - min_y) + PAD * 2.0;

    let mut out = String::new();
    out.push_str(&format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="Segoe UI, system-ui, sans-serif">"#,
        w = num(width),
        h = num(height),
    ));
    out.push_str(&format!(
        r#"<rect width="100%" height="100%" fill="{SHEET}"/>"#
    ));
    out.push_str(
        r##"<defs>
  <marker id="flow-arrow" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto">
    <path d="M 0 0 L 10 4 L 0 8 z" fill="#141c2b"/>
  </marker>
  <marker id="flow-arrow-cross" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto">
    <path d="M 0 0 L 10 4 L 0 8 z" fill="#6f2a1f"/>
  </marker>
</defs>"##,
    );
    out.push_str(&format!(
        r#"<g transform="translate({tx},{ty})">"#,
        tx = num(-x0),
        ty = num(-y0)
    ));

    for (boundary, rect) in &boundaries {
        if is_line_boundary(&boundary.properties) {
            continue;
        }
        draw_box_boundary(&mut out, boundary, *rect);
    }
    for (boundary, rect) in &boundaries {
        if is_line_boundary(&boundary.properties) {
            draw_line_boundary(&mut out, boundary, *rect);
        }
    }
    for (flow, points, crosses) in &drawn_flows {
        draw_flow(&mut out, flow, points, *crosses);
    }
    for (element, rect) in &elements {
        draw_element(&mut out, element, *rect);
    }

    out.push_str("</g></svg>");
    out
}

pub fn render_png(svg: &str) -> AppResult<Vec<u8>> {
    let tree = usvg::Tree::from_str(svg, &usvg::Options::default())
        .map_err(|e| AppError::Internal(format!("diagram svg: {e}")))?;
    let size = tree.size();
    let base_w = size.width().max(1.0);
    let base_h = size.height().max(1.0);
    let mut scale = 2.0_f32;
    let long = base_w.max(base_h) * scale;
    if long > 4096.0 {
        scale = 4096.0 / base_w.max(base_h);
    }
    let width = (base_w * scale).round().max(1.0) as u32;
    let height = (base_h * scale).round().max(1.0) as u32;
    let mut pixmap = tiny_skia::Pixmap::new(width, height)
        .ok_or_else(|| AppError::Internal("diagram pixmap".into()))?;
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(scale, scale),
        &mut pixmap.as_mut(),
    );
    pixmap
        .encode_png()
        .map_err(|e| AppError::Internal(format!("diagram png: {e}")))
}

pub fn filename(model_name: &str, ext: &str) -> String {
    let slug = crate::ids::slugify(model_name);
    if slug.is_empty() {
        format!("architecture.{ext}")
    } else {
        format!("{slug}.{ext}")
    }
}

fn empty_svg() -> String {
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 480 200" width="480" height="200" font-family="Segoe UI, system-ui, sans-serif"><rect width="100%" height="100%" fill="{SHEET}"/><text x="240" y="108" text-anchor="middle" fill="{MUTE}" font-size="14">No architecture to draw.</text></svg>"#
    )
}

fn element_rect(el: &CanonicalElement) -> Rect {
    let (dw, dh) = if el.type_name == "text" {
        (TEXT_W, TEXT_H)
    } else {
        (ELEMENT_W, ELEMENT_H)
    };
    Rect {
        x: el.position.as_ref().map(|p| p.x).unwrap_or(0.0),
        y: el.position.as_ref().map(|p| p.y).unwrap_or(0.0),
        w: el
            .size
            .as_ref()
            .map(|s| s.width)
            .filter(|w| *w > 0.0)
            .unwrap_or(dw),
        h: el
            .size
            .as_ref()
            .map(|s| s.height)
            .filter(|h| *h > 0.0)
            .unwrap_or(dh),
    }
}

fn boundary_rect(b: &CanonicalBoundary) -> Rect {
    let line = is_line_boundary(&b.properties);
    let (dw, dh) = if line {
        (LINE_W, LINE_H)
    } else {
        (BOX_W, BOX_H)
    };
    Rect {
        x: b.position.as_ref().map(|p| p.x).unwrap_or(0.0),
        y: b.position.as_ref().map(|p| p.y).unwrap_or(0.0),
        w: b.size
            .as_ref()
            .map(|s| s.width)
            .filter(|w| *w > 0.0)
            .unwrap_or(dw),
        h: b.size
            .as_ref()
            .map(|s| s.height)
            .filter(|h| *h > 0.0)
            .unwrap_or(dh),
    }
}

fn draw_box_boundary(out: &mut String, boundary: &CanonicalBoundary, rect: Rect) {
    out.push_str(&format!(
        r#"<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="none" stroke="{RULE}" stroke-width="1.5" stroke-dasharray="8 5"/>"#,
        x = num(rect.x),
        y = num(rect.y),
        w = num(rect.w),
        h = num(rect.h),
    ));
    out.push_str(&format!(
        r#"<text x="{x}" y="{y}" fill="{MUTE}" font-size="11">{label}</text>"#,
        x = num(rect.x + 8.0),
        y = num(rect.y + 14.0),
        label = escape_xml(&boundary.name),
    ));
}

fn draw_line_boundary(out: &mut String, boundary: &CanonicalBoundary, rect: Rect) {
    let units = line_points(&boundary.properties);
    let sheet: Vec<Point> = units
        .into_iter()
        .map(|p| Point {
            x: rect.x + p.x * rect.w,
            y: rect.y + p.y * rect.h,
        })
        .collect();
    let path = smooth_path(&sheet);
    out.push_str(&format!(
        r#"<path d="{path}" fill="none" stroke="{RULE}" stroke-width="1.75" stroke-dasharray="8 5"/>"#
    ));
    if boundary
        .properties
        .get("show_label")
        .and_then(Value::as_bool)
        == Some(true)
        && !boundary.name.is_empty()
    {
        let label_at = label_point(&sheet);
        out.push_str(&format!(
            r#"<text x="{x}" y="{y}" fill="{MUTE}" font-size="11">{label}</text>"#,
            x = num(label_at.x),
            y = num(label_at.y - 6.0),
            label = escape_xml(&boundary.name),
        ));
    }
}

fn draw_flow(out: &mut String, flow: &CanonicalFlow, points: &[Point], crosses: bool) {
    let path = smooth_path(points);
    let color = if crosses { OXIDE } else { INK };
    let dash = if crosses {
        r#" stroke-dasharray="6 4""#
    } else {
        ""
    };
    let marker = if crosses {
        "url(#flow-arrow-cross)"
    } else {
        "url(#flow-arrow)"
    };
    out.push_str(&format!(
        r#"<path d="{path}" fill="none" stroke="{color}" stroke-width="1.5"{dash} marker-end="{marker}"/>"#
    ));
    if let Some(protocol) = flow
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let at = label_point(points);
        out.push_str(&format!(
            r#"<text x="{x}" y="{y}" text-anchor="middle" fill="{color}" font-size="11">{label}</text>"#,
            x = num(at.x),
            y = num(at.y - 8.0),
            label = escape_xml(protocol),
        ));
    }
}

fn draw_element(out: &mut String, el: &CanonicalElement, rect: Rect) {
    match el.type_name.as_str() {
        "text" => {
            out.push_str(&format!(
                r#"<line x1="{x}" y1="{y1}" x2="{x}" y2="{y2}" stroke="{PATINA}" stroke-width="2"/>"#,
                x = num(rect.x + 2.0),
                y1 = num(rect.y + 4.0),
                y2 = num(rect.y + rect.h - 4.0),
            ));
            draw_wrapped_text(
                out,
                &el.name,
                rect.x + 12.0,
                rect.y + 18.0,
                rect.w - 18.0,
                INK,
                13.0,
            );
        }
        "data_store" => {
            out.push_str(&format!(
                r#"<line x1="{x1}" y1="{y}" x2="{x2}" y2="{y}" stroke="{INK}" stroke-width="2.5"/>"#,
                x1 = num(rect.x),
                x2 = num(rect.x + rect.w),
                y = num(rect.y),
            ));
            out.push_str(&format!(
                r#"<line x1="{x1}" y1="{y}" x2="{x2}" y2="{y}" stroke="{INK}" stroke-width="2.5"/>"#,
                x1 = num(rect.x),
                x2 = num(rect.x + rect.w),
                y = num(rect.y + rect.h),
            ));
            draw_kind_and_name(out, el, rect);
        }
        "external_entity" => {
            out.push_str(&format!(
                r#"<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{FILL}" stroke="{INK}" stroke-width="1.5" stroke-dasharray="6 4"/>"#,
                x = num(rect.x),
                y = num(rect.y),
                w = num(rect.w),
                h = num(rect.h),
            ));
            draw_kind_and_name(out, el, rect);
        }
        "process" => {
            out.push_str(&format!(
                r#"<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{FILL}" stroke="{INK}" stroke-width="1.5"/>"#,
                x = num(rect.x),
                y = num(rect.y),
                w = num(rect.w),
                h = num(rect.h),
                rx = num(rect.h / 2.0),
            ));
            draw_kind_and_name(out, el, rect);
        }
        "api_endpoint" => {
            out.push_str(&format!(
                r#"<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{FILL}" stroke="{INK}" stroke-width="1.5"/>"#,
                x = num(rect.x),
                y = num(rect.y),
                w = num(rect.w),
                h = num(rect.h),
            ));
            out.push_str(&format!(
                r#"<rect x="{x}" y="{y}" width="4" height="{h}" fill="{OXIDE}"/>"#,
                x = num(rect.x),
                y = num(rect.y),
                h = num(rect.h),
            ));
            draw_kind_and_name(out, el, rect);
        }
        "queue" => {
            out.push_str(&format!(
                r#"<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" ry="{ry}" fill="{QUEUE_FILL}" stroke="{INK}" stroke-width="1.5" stroke-dasharray="2 3"/>"#,
                x = num(rect.x),
                y = num(rect.y),
                w = num(rect.w),
                h = num(rect.h),
                rx = num(rect.w * 0.4),
                ry = num(rect.h * 0.18),
            ));
            draw_kind_and_name(out, el, rect);
        }
        _ => {
            out.push_str(&format!(
                r#"<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{FILL}" stroke="{INK}" stroke-width="1.5"/>"#,
                x = num(rect.x),
                y = num(rect.y),
                w = num(rect.w),
                h = num(rect.h),
            ));
            draw_kind_and_name(out, el, rect);
        }
    }
}

fn draw_kind_and_name(out: &mut String, el: &CanonicalElement, rect: Rect) {
    let kind = el.type_name.replace('_', " ");
    out.push_str(&format!(
        r#"<text x="{x}" y="{y}" fill="{MUTE}" font-size="10">{kind}</text>"#,
        x = num(rect.x + 12.0),
        y = num(rect.y + 18.0),
        kind = escape_xml(&kind),
    ));
    draw_wrapped_text(
        out,
        &el.name,
        rect.x + 12.0,
        rect.y + 36.0,
        rect.w - 24.0,
        INK,
        13.0,
    );
}

fn draw_wrapped_text(
    out: &mut String,
    text: &str,
    x: f64,
    y: f64,
    max_width: f64,
    fill: &str,
    size: f64,
) {
    let max_chars = ((max_width / (size * 0.58)).floor() as usize).max(8);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
            continue;
        }
        if current.len() + 1 + word.len() > max_chars {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        } else {
            current.push(' ');
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(text.to_string());
    }
    for (i, line) in lines.iter().take(4).enumerate() {
        out.push_str(&format!(
            r#"<text x="{x}" y="{y}" fill="{fill}" font-size="{size}" font-weight="600">{line}</text>"#,
            x = num(x),
            y = num(y + i as f64 * (size + 3.0)),
            size = num(size),
            line = escape_xml(line),
        ));
    }
}

fn flow_points(flow: &CanonicalFlow, source: Rect, target: Rect) -> Vec<Point> {
    let (src_handle, tgt_handle) = handles_for(flow, source, target);
    let start = point_from_handle(source, src_handle);
    let end = point_from_handle(target, tgt_handle);
    let mut points = vec![start];
    points.extend(waypoints(&flow.properties));
    points.push(end);
    points
}

fn handles_for(flow: &CanonicalFlow, source: Rect, target: Rect) -> (Handle, Handle) {
    let src = parse_handle(flow.properties.get("source_handle"));
    let tgt = parse_handle(flow.properties.get("target_handle"));
    match (src, tgt) {
        (Some(a), Some(b)) => (a, b),
        _ => facing_handles(source, target),
    }
}

fn facing_handles(source: Rect, target: Rect) -> (Handle, Handle) {
    let dx = (target.x + target.w / 2.0) - (source.x + source.w / 2.0);
    let dy = (target.y + target.h / 2.0) - (source.y + source.h / 2.0);
    if dx.abs() >= dy.abs() {
        if dx >= 0.0 {
            (
                Handle {
                    side: "right",
                    offset: 0.5,
                },
                Handle {
                    side: "left",
                    offset: 0.5,
                },
            )
        } else {
            (
                Handle {
                    side: "left",
                    offset: 0.5,
                },
                Handle {
                    side: "right",
                    offset: 0.5,
                },
            )
        }
    } else if dy >= 0.0 {
        (
            Handle {
                side: "bottom",
                offset: 0.5,
            },
            Handle {
                side: "top",
                offset: 0.5,
            },
        )
    } else {
        (
            Handle {
                side: "top",
                offset: 0.5,
            },
            Handle {
                side: "bottom",
                offset: 0.5,
            },
        )
    }
}

fn parse_handle(value: Option<&Value>) -> Option<Handle> {
    let raw = value.and_then(Value::as_str)?;
    let raw = raw.strip_prefix("rail-").unwrap_or(raw);
    let mut parts = raw.split(':');
    let side = match parts.next()? {
        "top" => "top",
        "right" => "right",
        "bottom" => "bottom",
        "left" => "left",
        _ => return None,
    };
    let offset = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.5)
        .clamp(0.0, 1.0);
    Some(Handle { side, offset })
}

fn point_from_handle(rect: Rect, handle: Handle) -> Point {
    let o = handle.offset;
    match handle.side {
        "top" => Point {
            x: rect.x + o * rect.w,
            y: rect.y,
        },
        "bottom" => Point {
            x: rect.x + o * rect.w,
            y: rect.y + rect.h,
        },
        "left" => Point {
            x: rect.x,
            y: rect.y + o * rect.h,
        },
        _ => Point {
            x: rect.x + rect.w,
            y: rect.y + o * rect.h,
        },
    }
}

fn waypoints(properties: &Value) -> Vec<Point> {
    properties
        .get("waypoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let x = row.get("x")?.as_f64()?;
            let y = row.get("y")?.as_f64()?;
            if x.is_finite() && y.is_finite() {
                Some(Point { x, y })
            } else {
                None
            }
        })
        .collect()
}

fn line_points(properties: &Value) -> Vec<Point> {
    let parsed: Vec<Point> = properties
        .get("points")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let x = row.get("x")?.as_f64()?.clamp(0.0, 1.0);
            let y = row.get("y")?.as_f64()?.clamp(0.0, 1.0);
            Some(Point { x, y })
        })
        .collect();
    if parsed.len() >= 2 {
        parsed
    } else {
        vec![Point { x: 0.0, y: 0.5 }, Point { x: 1.0, y: 0.5 }]
    }
}

fn is_line_boundary(properties: &Value) -> bool {
    properties.get("shape").and_then(Value::as_str) == Some("line")
}

fn is_crossing(properties: &Value) -> bool {
    properties
        .get("crosses_trust_boundary")
        .and_then(Value::as_bool)
        == Some(true)
}

fn smooth_path(points: &[Point]) -> String {
    if points.is_empty() {
        return String::new();
    }
    if points.len() == 1 {
        return format!("M {},{}", num(points[0].x), num(points[0].y));
    }
    if points.len() == 2 {
        return format!(
            "M {},{} L {},{}",
            num(points[0].x),
            num(points[0].y),
            num(points[1].x),
            num(points[1].y)
        );
    }
    let mut path = format!("M {},{}", num(points[0].x), num(points[0].y));
    for i in 0..points.len() - 1 {
        let p0 = points[if i == 0 { 0 } else { i - 1 }];
        let p1 = points[i];
        let p2 = points[i + 1];
        let p3 = points.get(i + 2).copied().unwrap_or(p2);
        let cp1x = p1.x + (p2.x - p0.x) / 6.0;
        let cp1y = p1.y + (p2.y - p0.y) / 6.0;
        let cp2x = p2.x - (p3.x - p1.x) / 6.0;
        let cp2y = p2.y - (p3.y - p1.y) / 6.0;
        path.push_str(&format!(
            " C {},{} {},{} {},{}",
            num(cp1x),
            num(cp1y),
            num(cp2x),
            num(cp2y),
            num(p2.x),
            num(p2.y)
        ));
    }
    path
}

fn label_point(points: &[Point]) -> Point {
    if points.is_empty() {
        return Point { x: 0.0, y: 0.0 };
    }
    if points.len() == 1 {
        return points[0];
    }
    let i = (points.len() - 1) / 2;
    let a = points[i];
    let b = points.get(i + 1).copied().unwrap_or(a);
    Point {
        x: (a.x + b.x) / 2.0,
        y: (a.y + b.y) / 2.0,
    }
}

fn num(v: f64) -> String {
    if !v.is_finite() {
        return "0".into();
    }
    if (v - v.round()).abs() < 0.001 {
        format!("{}", v.round() as i64)
    } else {
        let s = format!("{v:.3}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::CanonicalModel;

    fn model(yaml: &str) -> CanonicalModel {
        CanonicalModel::from_yaml(yaml).unwrap()
    }

    #[test]
    fn empty_model_explains_there_is_nothing_to_draw() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Empty
"#,
        ));
        assert!(svg.contains("No architecture to draw."), "{svg}");
        assert!(svg.contains("<svg"), "{svg}");
    }

    #[test]
    fn process_is_a_capsule_and_uses_default_size() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Capsule
elements:
  - id: api
    type: process
    name: API Service
    position: { x: 40, y: 40 }
"#,
        ));
        assert!(svg.contains("API Service"), "{svg}");
        assert!(svg.contains("process"), "{svg}");
        assert!(svg.contains("rx=\""), "{svg}");
        assert!(svg.contains("width=\"180\""), "{svg}");
        assert!(svg.contains("height=\"72\""), "{svg}");
    }

    #[test]
    fn data_store_is_open_ended_and_text_has_no_type_label() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Store
elements:
  - id: db
    type: data_store
    name: Postgres
    position: { x: 20, y: 20 }
    size: { width: 180, height: 72 }
  - id: note
    type: text
    name: Keep secrets out of logs
    position: { x: 20, y: 120 }
    size: { width: 220, height: 100 }
"#,
        ));
        assert!(svg.contains("Postgres"), "{svg}");
        assert!(svg.contains("data store"), "{svg}");
        assert!(svg.contains("<line"), "{svg}");
        assert!(svg.contains("Keep secrets out of logs"), "{svg}");
        assert!(!svg.contains(">text<"), "{svg}");
    }

    #[test]
    fn user_text_is_xml_escaped() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Esc
elements:
  - id: p
    type: process
    name: "A <script>alert(1)</script>"
    position: { x: 10, y: 10 }
"#,
        ));
        assert!(svg.contains("&lt;script&gt;"), "{svg}");
        assert!(!svg.contains("<script>alert(1)</script>"), "{svg}");
    }

    #[test]
    fn flow_draws_protocol_and_omits_dangling_edges() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Flows
elements:
  - id: a
    type: external_entity
    name: User
    position: { x: 0, y: 40 }
  - id: b
    type: process
    name: API
    position: { x: 240, y: 40 }
flows:
  - id: ok
    source_id: a
    target_id: b
    protocol: HTTPS
  - id: dangling
    source_id: a
    target_id: missing
    protocol: DROP
"#,
        ));
        assert!(svg.contains("HTTPS"), "{svg}");
        assert!(!svg.contains("DROP"), "{svg}");
        assert!(svg.contains("<path"), "{svg}");
    }

    #[test]
    fn crossing_flow_is_dashed_and_waypoints_emit_cubics() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Bend
elements:
  - id: a
    type: process
    name: A
    position: { x: 0, y: 0 }
  - id: b
    type: process
    name: B
    position: { x: 300, y: 0 }
flows:
  - id: f
    source_id: a
    target_id: b
    protocol: gRPC
    properties:
      crosses_trust_boundary: true
      source_handle: right
      target_handle: left
      waypoints:
        - { x: 160, y: 80 }
"#,
        ));
        assert!(svg.contains("stroke-dasharray=\"6 4\""), "{svg}");
        assert!(svg.contains(" C "), "{svg}");
    }

    #[test]
    fn line_boundary_draws_a_dashed_path() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Line
boundaries:
  - id: tb
    name: Corporate
    position: { x: 10, y: 10 }
    size: { width: 520, height: 120 }
    properties:
      shape: line
      points:
        - { x: 0, y: 0.5 }
        - { x: 1, y: 0.5 }
"#,
        ));
        assert!(svg.contains("<path"), "{svg}");
        assert!(svg.contains("stroke-dasharray"), "{svg}");
        assert!(!svg.contains("Corporate"), "{svg}");
    }

    #[test]
    fn png_starts_with_png_magic() {
        let svg = render_svg(&model(
            r#"
schema_version: "1.0"
id: m
name: Raster
elements:
  - id: p
    type: process
    name: API
    position: { x: 20, y: 20 }
"#,
        ));
        let png = render_png(&svg).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "len={}", png.len());
    }

    #[test]
    fn filename_slugs_the_model_name() {
        assert_eq!(filename("Checkout API!", "svg"), "checkout-api.svg");
        assert_eq!(filename("", "png"), "architecture.png");
    }
}
