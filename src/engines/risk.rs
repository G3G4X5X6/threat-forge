use serde::{Deserialize, Serialize};

use crate::domain::CandidateHit;

/// One band of the score ladder: every score up to and including `max` reads as `level`.
/// Bands are kept with the model so a 3x3 matrix can reach `critical` without pretending a
/// 5x5 threshold applies to it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RiskLevelBand {
    #[serde(default = "no_score")]
    pub max: i64,
    #[serde(default = "unknown_level")]
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskModelDef {
    #[serde(default = "five")]
    pub likelihood: Vec<i64>,
    #[serde(default = "five")]
    pub impact: Vec<i64>,
    /// Ascending score bands. An older stored definition without them falls back to the
    /// default 5x5 ladder, so no existing model becomes unreadable.
    #[serde(default)]
    pub bands: Vec<RiskLevelBand>,
}

fn five() -> Vec<i64> {
    vec![1, 2, 3, 4, 5]
}

fn no_score() -> i64 {
    5
}

fn unknown_level() -> String {
    "low".into()
}

/// Ordered low → high. The last band is the top of the ladder.
pub const RISK_LEVEL_ORDER: [&str; 4] = ["low", "medium", "high", "critical"];

/// `max_i64` stands in for an open-ended last band.
pub const RISK_MAX: i64 = i64::MAX;

pub fn default_bands() -> Vec<RiskLevelBand> {
    [
        (5, "low"),
        (11, "medium"),
        (19, "high"),
        (RISK_MAX, "critical"),
    ]
    .into_iter()
    .map(|(max, level)| RiskLevelBand {
        max,
        level: level.into(),
    })
    .collect()
}

/// Score ladder scaled to a matrix: the top of the matrix is always `critical`, which is what a
/// configured 3x3 needs and what the fixed 5x5 cutoffs could never express. A 5x5 gets the same
/// ladder as `default_bands` because the scale is the product of the two axes.
pub fn bands_for_axes(likelihood: &[i64], impact: &[i64]) -> Vec<RiskLevelBand> {
    let lmax = likelihood.iter().copied().max().unwrap_or(5).max(1);
    let imax = impact.iter().copied().max().unwrap_or(5).max(1);
    let top = lmax.saturating_mul(imax).max(1);
    [
        ("low", 1, 5),
        ("medium", 2, 5),
        ("high", 3, 5),
        ("critical", 1, 1),
    ]
    .into_iter()
    .map(|(level, num, den)| RiskLevelBand {
        max: if den == 1 {
            RISK_MAX
        } else {
            ((top * num) / den).max(1)
        },
        level: level.into(),
    })
    .collect()
}

impl Default for RiskModelDef {
    fn default() -> Self {
        Self {
            likelihood: five(),
            impact: five(),
            bands: default_bands(),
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

    /// Ascending, de-duplicated ladder, defaulting when the stored bands are unusable.
    pub fn level_bands(&self) -> Vec<RiskLevelBand> {
        let mut bands: Vec<RiskLevelBand> = self
            .bands
            .iter()
            .filter(|band| band.max >= 0 && !band.level.trim().is_empty())
            .cloned()
            .collect();
        if bands.is_empty() {
            return default_bands();
        }
        bands.sort_by_key(|band| band.max);
        bands.dedup_by_key(|band| band.max);
        // The top band must be open-ended, otherwise a score above every cutoff has no level.
        if let Some(last) = bands.last_mut() {
            last.max = RISK_MAX;
        }
        bands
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

/// The band a score falls into, using the active model's own ladder.
pub fn risk_level(def: &RiskModelDef, score: i64) -> String {
    let bands = def.level_bands();
    bands
        .iter()
        .find(|band| score <= band.max)
        .or_else(|| bands.last())
        .map(|band| band.level.clone())
        .unwrap_or_else(|| "low".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matrix_is_5x5() {
        assert_eq!(from_severity("high"), (4, 4, 16));
        assert_eq!(risk_level(&RiskModelDef::default(), 16), "high");
        assert_eq!(score(5, 5), 25);
    }

    #[test]
    fn default_ladder_covers_every_five_by_five_score() {
        let def = RiskModelDef::default();
        assert_eq!(risk_level(&def, 1), "low");
        assert_eq!(risk_level(&def, 5), "low");
        assert_eq!(risk_level(&def, 6), "medium");
        assert_eq!(risk_level(&def, 11), "medium");
        assert_eq!(risk_level(&def, 12), "high");
        assert_eq!(risk_level(&def, 19), "high");
        assert_eq!(risk_level(&def, 20), "critical");
        assert_eq!(risk_level(&def, 25), "critical");
    }

    #[test]
    fn stored_definition_without_bands_keeps_the_default_ladder() {
        let def = RiskModelDef::parse(r#"{"likelihood":[1,2,3,4,5],"impact":[1,2,3,4,5]}"#);
        assert_eq!(def.level_bands(), default_bands());
        assert_eq!(risk_level(&def, 20), "critical");
    }

    #[test]
    fn a_configured_three_by_three_can_still_reach_critical() {
        let def = RiskModelDef {
            likelihood: vec![1, 2, 3],
            impact: vec![1, 2, 3],
            bands: bands_for_axes(&[1, 2, 3], &[1, 2, 3]),
        };
        assert_eq!(from_severity_with(&def, "critical"), (3, 3, 9));
        assert_eq!(score_with(&def, 9, 9), 9);
        // The cutoffs are the fixed 1-25 ones no longer: the top of this matrix is critical.
        assert_eq!(risk_level(&def, 9), "critical");
        assert_eq!(risk_level(&def, 5), "high");
        assert_eq!(risk_level(&def, 3), "medium");
        assert_eq!(risk_level(&def, 1), "low");
    }

    #[test]
    fn a_ten_point_axis_scales_its_ladder_and_stays_open_ended() {
        let axes: Vec<i64> = (1..=10).collect();
        let def = RiskModelDef {
            likelihood: axes.clone(),
            impact: axes.clone(),
            bands: bands_for_axes(&axes, &axes),
        };
        assert_eq!(def.level_bands().last().map(|b| b.max), Some(RISK_MAX));
        assert_eq!(risk_level(&def, 100), "critical");
        assert_eq!(risk_level(&def, 95), "critical");
    }

    #[test]
    fn an_unusable_stored_ladder_falls_back_to_the_default() {
        let def = RiskModelDef {
            likelihood: five(),
            impact: five(),
            bands: vec![RiskLevelBand {
                max: 20,
                level: "  ".into(),
            }],
        };
        assert_eq!(def.level_bands(), default_bands());
    }

    #[test]
    fn an_unsorted_stored_ladder_is_sorted_and_capped() {
        let def = RiskModelDef {
            likelihood: five(),
            impact: five(),
            bands: vec![
                RiskLevelBand {
                    max: 5,
                    level: "low".into(),
                },
                RiskLevelBand {
                    max: 25,
                    level: "critical".into(),
                },
                RiskLevelBand {
                    max: 12,
                    level: "high".into(),
                },
            ],
        };
        let levels: Vec<(i64, String)> = def
            .level_bands()
            .into_iter()
            .map(|band| (band.max, band.level))
            .collect();
        assert_eq!(
            levels,
            vec![
                (5, "low".into()),
                (12, "high".into()),
                (RISK_MAX, "critical".into()),
            ]
        );
    }
}
