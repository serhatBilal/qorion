//! Static SVG dot plots on a logarithmic axis (values span several orders of magnitude, so dots
//! rather than bars: a bar's length on a log axis has no meaning). Each dot carries a `<title>`
//! tooltip with the exact value; a legend names the series; the report's tables carry the data.
//! Palette: categorical slots 1 (blue) and 2 (orange) of the reference palette, text in neutral
//! inks, recessive grid.

use std::fmt::Write as _;

const SERIES: [&str; 2] = ["#257de0", "#f47230"];
const TEXT: &str = "#191919";
const TEXT2: &str = "#666666";
const GRID: &str = "#e6e6e6";

pub struct Row {
    pub label: String,
    /// `(series index, value)`; missing series are simply absent.
    pub values: Vec<(usize, f64)>,
}

pub struct Plot<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    pub unit: &'a str,
    pub series: &'a [&'a str],
    pub rows: Vec<Row>,
    /// Formats a value for tooltips and tick labels.
    pub fmt: fn(f64) -> String,
}

/// "10.000 µs" -> "10 µs", "1.500k" -> "1.5k" (tick labels only).
fn trim_zeros(label: &str) -> String {
    let split = label
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(label.len());
    let (num, rest) = label.split_at(split);
    let num = if num.contains('.') {
        num.trim_end_matches('0').trim_end_matches('.')
    } else {
        num
    };
    format!("{num}{rest}")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[must_use]
pub fn dot_plot(p: &Plot<'_>) -> String {
    let (w, left, right, top, row_h) = (820.0_f64, 230.0_f64, 30.0_f64, 78.0_f64, 30.0_f64);
    let h = top + row_h * p.rows.len() as f64 + 46.0;
    let vals: Vec<f64> = p
        .rows
        .iter()
        .flat_map(|r| r.values.iter().map(|v| v.1))
        .filter(|v| *v > 0.0)
        .collect();
    let lo = vals
        .iter()
        .copied()
        .fold(f64::INFINITY, f64::min)
        .log10()
        .floor();
    let hi = vals
        .iter()
        .copied()
        .fold(0.0, f64::max)
        .log10()
        .ceil()
        .max(lo + 1.0);
    let x = |v: f64| left + (v.log10() - lo) / (hi - lo) * (w - left - right);
    let mut s = String::new();
    let _ = write!(
        s,
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" role="img" aria-label="{}">"#,
        esc(p.title)
    );
    let _ = write!(s, r##"<rect width="100%" height="100%" fill="#ffffff"/>"##);
    let _ = write!(
        s,
        r#"<text x="16" y="26" font-size="16" font-weight="600" fill="{TEXT}">{}</text>"#,
        esc(p.title)
    );
    let _ = write!(
        s,
        r#"<text x="16" y="46" font-size="12" fill="{TEXT2}">{}</text>"#,
        esc(p.subtitle)
    );
    // legend
    let mut lx = 16.0;
    for (i, name) in p.series.iter().enumerate() {
        let _ = write!(
            s,
            r#"<circle cx="{}" cy="64" r="5" fill="{}"/>"#,
            lx + 5.0,
            SERIES[i % 2]
        );
        let _ = write!(
            s,
            r#"<text x="{}" y="68" font-size="12" fill="{TEXT}">{}</text>"#,
            lx + 15.0,
            esc(name)
        );
        lx += 24.0 + 7.0 * name.len() as f64;
    }
    // decade grid and ticks
    let bottom = top + row_h * p.rows.len() as f64;
    let mut d = lo;
    while d <= hi + 1e-9 {
        let v = 10f64.powf(d);
        let xx = x(v);
        let _ = write!(
            s,
            r#"<line x1="{xx:.1}" y1="{top}" x2="{xx:.1}" y2="{bottom}" stroke="{GRID}" stroke-width="1"/>"#
        );
        let _ = write!(
            s,
            r#"<text x="{xx:.1}" y="{}" font-size="11" fill="{TEXT2}" text-anchor="middle">{}</text>"#,
            bottom + 16.0,
            esc(&trim_zeros(&(p.fmt)(v)))
        );
        d += 1.0;
    }
    let _ = write!(
        s,
        r#"<text x="{}" y="{}" font-size="11" fill="{TEXT2}" text-anchor="end">{} (log scale)</text>"#,
        w - right,
        bottom + 34.0,
        esc(p.unit)
    );
    for (i, r) in p.rows.iter().enumerate() {
        let cy = top + row_h * (i as f64 + 0.5);
        let _ = write!(
            s,
            r#"<text x="{}" y="{:.1}" font-size="12" fill="{TEXT}" text-anchor="end">{}</text>"#,
            left - 12.0,
            cy + 4.0,
            esc(&r.label)
        );
        let _ = write!(
            s,
            r#"<line x1="{left}" y1="{cy:.1}" x2="{}" y2="{cy:.1}" stroke="{GRID}" stroke-width="1" stroke-dasharray="2 3"/>"#,
            w - right
        );
        for &(si, v) in &r.values {
            if v <= 0.0 {
                continue;
            }
            let _ = write!(
                s,
                r##"<circle cx="{:.1}" cy="{cy:.1}" r="6" fill="{}" stroke="#ffffff" stroke-width="2"><title>{} · {}: {}</title></circle>"##,
                x(v),
                SERIES[si % 2],
                esc(&r.label),
                esc(p.series.get(si).copied().unwrap_or("")),
                esc(&(p.fmt)(v))
            );
        }
    }
    s.push_str("</svg>\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_labels_are_trimmed() {
        assert_eq!(trim_zeros("10.000 µs"), "10 µs");
        assert_eq!(trim_zeros("1.500k"), "1.5k");
        assert_eq!(trim_zeros("100 B"), "100 B");
    }

    #[test]
    fn renders_valid_looking_svg() {
        let p = Plot {
            title: "t",
            subtitle: "s",
            unit: "µs",
            series: &["a", "b"],
            rows: vec![Row {
                label: "x<y".into(),
                values: vec![(0, 10.0), (1, 1000.0)],
            }],
            fmt: |v| format!("{v}"),
        };
        let svg = dot_plot(&p);
        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>\n"));
        assert!(svg.contains("x&lt;y"));
        assert_eq!(svg.matches("<circle").count(), 4); // 2 legend + 2 dots
    }
}
