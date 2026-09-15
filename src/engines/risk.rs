use serde::{Deserialize, Serialize};

use crate::domain::CandidateHit;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskModelDef {
    #[serde(default = "five")]
    pub likelihood: Vec<i64>,
    #[serde(default = "five")]
    pub impact: Vec<i64>,
}

fn five() -> Vec<i64> {
    vec![1, 2, 3, 4, 5]
}

impl Default for RiskModelDef {
    fn default() -> Self {
        Self {
            likelihood: five(),
            impact: five(),
        }
    }
}

impl RiskModelDef {
    pub fn parse(json: &str) -> Self {
        serde_json::from_str(json).unwrap_or_default()
    }

    pub fn max_axis(&self) -> i64 {
        self.likelihood
            .iter()
            .copied()
            .max()
            .unwrap_or(5)
            .max(self.impact.iter().copied().max().unwrap_or(5))
    }
}

pub fn score(likelihood: i64, impact: i64) -> i64 {
    score_with(&RiskModelDef::default(), likelihood, impact)
}

pub fn score_with(def: &RiskModelDef, likelihood: i64, impact: i64) -> i64 {
    let lmax = def.likelihood.iter().copied().max().unwrap_or(5);
    let imax = def.impact.iter().copied().max().unwrap_or(5);
    let lmin = def.likelihood.iter().copied().min().unwrap_or(1);
    let imin = def.impact.iter().copied().min().unwrap_or(1);
    likelihood.clamp(lmin, lmax) * impact.clamp(imin, imax)
}

pub fn from_severity(severity: &str) -> (i64, i64, i64) {
    from_severity_with(&RiskModelDef::default(), severity)
}

pub fn from_severity_with(def: &RiskModelDef, severity: &str) -> (i64, i64, i64) {
    let max = def.max_axis();
    let (l, i) = match severity.to_ascii_lowercase().as_str() {
        "critical" => (max, max),
        "high" => (scale(max, 4, 5), scale(max, 4, 5)),
        "medium" => (scale(max, 3, 5), scale(max, 3, 5)),
        "low" => (scale(max, 2, 5), scale(max, 2, 5)),
        _ => (scale(max, 1, 5), scale(max, 1, 5)),
    };
    (l, i, score_with(def, l, i))
}

fn scale(max: i64, num: i64, den: i64) -> i64 {
    ((max * num) / den).max(1)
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

    #[test]
    fn configurable_3x3_clamps_critical() {
        let def = RiskModelDef {
            likelihood: vec![1, 2, 3],
            impact: vec![1, 2, 3],
        };
        assert_eq!(from_severity_with(&def, "critical"), (3, 3, 9));
        assert_eq!(score_with(&def, 9, 9), 9);
    }
}
