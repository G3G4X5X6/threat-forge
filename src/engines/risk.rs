use crate::domain::CandidateHit;

pub fn score(likelihood: i64, impact: i64) -> i64 {
    likelihood.clamp(1, 5) * impact.clamp(1, 5)
}

pub fn from_severity(severity: &str) -> (i64, i64, i64) {
    let (l, i) = match severity.to_ascii_lowercase().as_str() {
        "critical" => (5, 5),
        "high" => (4, 4),
        "medium" => (3, 3),
        "low" => (2, 2),
        _ => (1, 1),
    };
    (l, i, score(l, i))
}

pub fn from_hit(hit: &CandidateHit) -> (i64, i64, i64) {
    from_severity(&hit.severity)
}

pub fn band(score: i64) -> &'static str {
    match score {
        20..=25 => "critical",
        12..=19 => "high",
        6..=11 => "medium",
        3..=5 => "low",
        _ => "info",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matrix_is_5x5() {
        assert_eq!(from_severity("high"), (4, 4, 16));
        assert_eq!(band(16), "high");
        assert_eq!(score(5, 5), 25);
    }
}
