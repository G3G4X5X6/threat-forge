//! Risk scoring.
//!
//! Three methods coexist, chosen per risk model and recorded on each risk when it is scored:
//!
//! - **DREAD** (default): five factors, each 1–10, and the score is their sum (5–50).
//! - **CVSS v3.1**: the published base-score formula over the eight base metrics (0.0–10.0).
//! - **Likelihood × Impact**: the classic matrix, where the score is the product of two axes.
//!
//! A model declares its method and its own score ladder. The ladder is the only portable
//! threshold: the three methods do not share a numeric scale, so `level` — not a raw score — is
//! what a gate or a report compares.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The scoring methods the platform can score a risk with. The wire names are the canonical ones
/// `as_str` reports, so a stored row, an exported file, and an API payload all say the same thing.
/// DREAD is the default: a definition that names no method is read as it.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub enum RiskMethod {
    /// DREAD: five factors, each 1–10, summed into 5–50.
    #[default]
    #[serde(rename = "dread")]
    Dread,
    /// CVSS v3.1 base metrics, scored 0.0–10.0.
    #[serde(rename = "cvss_31")]
    Cvss31,
    /// Likelihood × Impact, where the score is the product of the two axes.
    #[serde(rename = "matrix")]
    Matrix,
}

impl RiskMethod {
    /// The canonical name: it is frozen in stored rows, exports, and API payloads.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dread => "dread",
            Self::Cvss31 => "cvss_31",
            Self::Matrix => "matrix",
        }
    }

    /// The method a stored name names, defaulting to DREAD — the platform default — for a row
    /// written by an older build or damaged in storage.
    pub fn from_key(key: &str) -> Self {
        match key.trim().to_ascii_lowercase().as_str() {
            "cvss_31" | "cvss31" | "cvss" => Self::Cvss31,
            "matrix" => Self::Matrix,
            _ => Self::Dread,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DREAD
// ---------------------------------------------------------------------------------------------

/// The five DREAD factors, in the order an interface should present them. The order is also the
/// order the per-factor history is recorded in, so a breakdown reads the same everywhere.
pub const DREAD_FACTORS: [&str; 5] = [
    "damage",
    "reproducibility",
    "exploitability",
    "affected_users",
    "discoverability",
];

/// Every factor is scored from 1 (least) to 10 (most).
pub const DREAD_FACTOR_MIN: i64 = 1;
pub const DREAD_FACTOR_MAX: i64 = 10;

/// The lowest and highest a DREAD total can be: five factors, each 1..10.
pub const DREAD_SCORE_MIN: i64 = DREAD_FACTOR_MIN * DREAD_FACTORS.len() as i64;
pub const DREAD_SCORE_MAX: i64 = DREAD_FACTOR_MAX * DREAD_FACTORS.len() as i64;

// ---------------------------------------------------------------------------------------------
// CVSS v3.1
// ---------------------------------------------------------------------------------------------

/// One CVSS v3.1 base metric: its stored key and the values it accepts, in the specification's
/// order. The order is what makes the assembled vector string valid.
#[derive(Debug, Clone, Copy)]
pub struct CvssMetric {
    pub key: &'static str,
    pub values: &'static [&'static str],
}

/// The eight base metrics, in CVSS v3.1 specification order.
pub const CVSS31_METRICS: [CvssMetric; 8] = [
    CvssMetric {
        key: "attack_vector",
        values: &["network", "adjacent", "local", "physical"],
    },
    CvssMetric {
        key: "attack_complexity",
        values: &["low", "high"],
    },
    CvssMetric {
        key: "privileges_required",
        values: &["none", "low", "high"],
    },
    CvssMetric {
        key: "user_interaction",
        values: &["none", "required"],
    },
    CvssMetric {
        key: "scope",
        values: &["unchanged", "changed"],
    },
    CvssMetric {
        key: "confidentiality",
        values: &["none", "low", "high"],
    },
    CvssMetric {
        key: "integrity",
        values: &["none", "low", "high"],
    },
    CvssMetric {
        key: "availability",
        values: &["none", "low", "high"],
    },
];

/// The CVSS v3.1 base score sentinel for "no impact": the specification assigns 0.0 when the
/// impact sub-score is zero, whatever the exploitability metrics say.
pub const CVSS31_NONE: f64 = 0.0;

/// The base score as tenths of a point, so a score column stays integral. A CVSS model's
/// `calculated_score` is `round(base * 10)`, which keeps the two-value structure of the published
/// score (7.5 is 75).
pub fn cvss31_scaled(base: f64) -> i64 {
    (base * 10.0).round() as i64
}

/// The severity bands of the CVSS v3.1 specification, expressed against the scaled score.
pub fn cvss31_bands() -> Vec<RiskLevelBand> {
    [
        (39, "low"),
        (69, "medium"),
        (89, "high"),
        (RISK_MAX, "critical"),
    ]
    .into_iter()
    .map(|(max, level)| RiskLevelBand {
        max,
        level: level.into(),
    })
    .collect()
}

/// The CVSS v3.1 base score, implemented from the specification's formulas (section 7.1).
pub fn cvss31_base_score(m: &Cvss31Metrics) -> Result<f64, String> {
    let av = match m.attack_vector.as_str() {
        "network" => 0.85,
        "adjacent" => 0.62,
        "local" => 0.55,
        "physical" => 0.2,
        other => return Err(format!("attack_vector `{other}` is not a CVSS v3.1 value")),
    };
    let ac = match m.attack_complexity.as_str() {
        "low" => 0.77,
        "high" => 0.44,
        other => {
            return Err(format!(
                "attack_complexity `{other}` is not a CVSS v3.1 value"
            ))
        }
    };
    let scope_changed = match m.scope.as_str() {
        "unchanged" => false,
        "changed" => true,
        other => return Err(format!("scope `{other}` is not a CVSS v3.1 value")),
    };
    let pr = match (m.scope.as_str(), m.privileges_required.as_str()) {
        ("changed", "none") | ("unchanged", "none") => 0.85,
        ("changed", "low") => 0.68,
        ("unchanged", "low") => 0.62,
        ("changed", "high") => 0.5,
        ("unchanged", "high") => 0.27,
        (_, other) => {
            return Err(format!(
                "privileges_required `{other}` is not a CVSS v3.1 value"
            ))
        }
    };
    let ui = match m.user_interaction.as_str() {
        "none" => 0.85,
        "required" => 0.62,
        other => {
            return Err(format!(
                "user_interaction `{other}` is not a CVSS v3.1 value"
            ))
        }
    };
    // The impact metrics are weighted as the specification's Impact Sub-Score defines them, not by
    // the metric's letter: High is 0.56, Low 0.22, None 0.
    let rank = |value: &str| match value {
        "none" => Some(0.0),
        "low" => Some(0.22),
        "high" => Some(0.56),
        _ => None,
    };
    let confidentiality = rank(&m.confidentiality).ok_or_else(|| {
        format!(
            "confidentiality `{}` is not a CVSS v3.1 value",
            m.confidentiality
        )
    })?;
    let integrity = rank(&m.integrity)
        .ok_or_else(|| format!("integrity `{}` is not a CVSS v3.1 value", m.integrity))?;
    let availability = rank(&m.availability)
        .ok_or_else(|| format!("availability `{}` is not a CVSS v3.1 value", m.availability))?;

    let iss: f64 = 1.0 - ((1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability));
    if iss <= 0.0 {
        return Ok(CVSS31_NONE);
    }
    let impact: f64 = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Ok(CVSS31_NONE);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let base: f64 = if scope_changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };
    // The specification's Roundup: up to one decimal place, capped at 10.0. The epsilon absorbs the
    // binary representation error in the formula's result — a 9.8 that lands a fraction above its
    // own tenth would otherwise round up to a 10.0 the specification does not assign — while a
    // genuine 6.05 still rounds up as the rule requires.
    let scaled = (base * 10.0) - 1e-9;
    Ok((scaled.ceil() / 10.0).clamp(0.0, 10.0))
}

/// The eight CVSS v3.1 base metrics as submitted. Every value is validated before it is scored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct Cvss31Metrics {
    pub attack_vector: String,
    pub attack_complexity: String,
    pub privileges_required: String,
    pub user_interaction: String,
    pub scope: String,
    pub confidentiality: String,
    pub integrity: String,
    pub availability: String,
}

impl Cvss31Metrics {
    pub fn get(&self, key: &str) -> Option<&String> {
        match key {
            "attack_vector" => Some(&self.attack_vector),
            "attack_complexity" => Some(&self.attack_complexity),
            "privileges_required" => Some(&self.privileges_required),
            "user_interaction" => Some(&self.user_interaction),
            "scope" => Some(&self.scope),
            "confidentiality" => Some(&self.confidentiality),
            "integrity" => Some(&self.integrity),
            "availability" => Some(&self.availability),
            _ => None,
        }
    }

    /// The canonical vector string, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
    pub fn vector(&self) -> Result<String, String> {
        let mut parts = vec!["CVSS:3.1".to_string()];
        for metric in CVSS31_METRICS {
            let value = self
                .get(metric.key)
                .ok_or_else(|| format!("{} is missing", metric.key))?;
            let code = cvss31_code(metric.key, value)
                .ok_or_else(|| format!("{} `{value}` is not a CVSS v3.1 value", metric.key))?;
            parts.push(format!("{}:{}", cvss31_abbreviation(metric.key), code));
        }
        Ok(parts.join("/"))
    }

    /// Reads a vector string a person pasted, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
    ///
    /// The metric order of the specification is not required here — a pasted vector is usually
    /// canonical, but a hand-written one is not, and the meaning is the same either way. Every
    /// metric must be present exactly once: a vector missing one cannot be scored, and silently
    /// filling the gap in would invent an input the analyst never stated.
    pub fn from_vector(vector: &str) -> Result<Self, String> {
        let trimmed = vector.trim();
        // The header is matched case-insensitively: a pasted vector may arrive as `cvss:3.1/…`,
        // and the metrics below are already read case-insensitively.
        let (header, body) = trimmed.split_once(['/', ':']).ok_or_else(|| {
            "a CVSS vector starts with `CVSS:3.1/`, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                .to_string()
        })?;
        match header.to_ascii_uppercase().as_str() {
            "CVSS" => {}
            other => {
                return Err(format!(
                    "`{other}` is not a CVSS vector header; it starts with `CVSS:3.1/`"
                ))
            }
        }
        // `CVSS:3.1/AV:N` splits on the first `:`, so the version is the head of the body.
        let (version, body) = body.split_once('/').ok_or_else(|| {
            "a CVSS vector starts with `CVSS:3.1/`, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                .to_string()
        })?;
        if !matches!(version.trim(), "3.1" | "3.0") {
            return Err(format!(
                "`{version}` is not a supported CVSS version; use 3.1"
            ));
        }
        let mut values: std::collections::BTreeMap<&'static str, &'static str> =
            std::collections::BTreeMap::new();
        for part in body.split('/') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (abbreviation, code) = part
                .split_once(':')
                .ok_or_else(|| format!("`{part}` is not a metric:value pair"))?;
            let key = cvss31_key(abbreviation.trim().to_ascii_uppercase().as_str())
                .ok_or_else(|| format!("`{abbreviation}` is not a CVSS v3.1 metric"))?;
            let value =
                cvss31_value(key, code.trim().to_ascii_uppercase().as_str()).ok_or_else(|| {
                    format!(
                        "`{code}` is not a CVSS v3.1 value for {}",
                        cvss31_abbreviation(key)
                    )
                })?;
            if values.insert(key, value).is_some() {
                return Err(format!(
                    "{} appears more than once",
                    cvss31_abbreviation(key)
                ));
            }
        }
        let missing: Vec<&str> = CVSS31_METRICS
            .iter()
            .filter(|metric| !values.contains_key(metric.key))
            .map(|metric| cvss31_abbreviation(metric.key))
            .collect();
        if !missing.is_empty() {
            return Err(format!("the vector is missing {}", missing.join(", ")));
        }
        let take = |key: &str| {
            values
                .get(key)
                .map(|value| (*value).to_string())
                .unwrap_or_default()
        };
        Ok(Self {
            attack_vector: take("attack_vector"),
            attack_complexity: take("attack_complexity"),
            privileges_required: take("privileges_required"),
            user_interaction: take("user_interaction"),
            scope: take("scope"),
            confidentiality: take("confidentiality"),
            integrity: take("integrity"),
            availability: take("availability"),
        })
    }
}

/// The single-letter metric abbreviation a vector string uses.
pub fn cvss31_abbreviation(key: &str) -> &'static str {
    match key {
        "attack_vector" => "AV",
        "attack_complexity" => "AC",
        "privileges_required" => "PR",
        "user_interaction" => "UI",
        "scope" => "S",
        "confidentiality" => "C",
        "integrity" => "I",
        "availability" => "A",
        _ => "",
    }
}

/// The single-letter value code a vector string uses.
pub fn cvss31_code(key: &str, value: &str) -> Option<&'static str> {
    Some(match (key, value) {
        ("attack_vector", "network") => "N",
        ("attack_vector", "adjacent") => "A",
        ("attack_vector", "local") => "L",
        ("attack_vector", "physical") => "P",
        ("attack_complexity", "low") => "L",
        ("attack_complexity", "high") => "H",
        ("privileges_required", "none") => "N",
        ("privileges_required", "low") => "L",
        ("privileges_required", "high") => "H",
        ("user_interaction", "none") => "N",
        ("user_interaction", "required") => "R",
        ("scope", "unchanged") => "U",
        ("scope", "changed") => "C",
        ("confidentiality", "high") => "H",
        ("confidentiality", "low") => "L",
        ("confidentiality", "none") => "N",
        ("integrity", "high") => "H",
        ("integrity", "low") => "L",
        ("integrity", "none") => "N",
        ("availability", "high") => "H",
        ("availability", "low") => "L",
        ("availability", "none") => "N",
        _ => return None,
    })
}

/// The stored key a vector abbreviation names, so a vector string can be parsed back.
pub fn cvss31_key(abbreviation: &str) -> Option<&'static str> {
    CVSS31_METRICS
        .iter()
        .find(|metric| cvss31_abbreviation(metric.key) == abbreviation)
        .map(|metric| metric.key)
}

/// The stored value a metric's vector code names.
pub fn cvss31_value(key: &str, code: &str) -> Option<&'static str> {
    CVSS31_METRICS
        .iter()
        .find(|metric| metric.key == key)
        .and_then(|metric| {
            metric
                .values
                .iter()
                .find(|value| cvss31_code(key, value) == Some(code))
                .copied()
        })
}

// ---------------------------------------------------------------------------------------------
// Likelihood x Impact
// ---------------------------------------------------------------------------------------------

pub fn default_likelihood_axis() -> Vec<i64> {
    (1..=5).collect()
}

pub fn default_impact_axis() -> Vec<i64> {
    (1..=5).collect()
}

/// The score ladder a matrix gets when the caller does not supply one: equal steps of the product
/// range. A 5×5 therefore reads 1-5 low, 6-10 medium, 11-15 high, 16+ critical, and a 3×3 reads
/// 1-1 low, 2-3 medium, 4-6 high, 7+ critical. The top band is always open-ended.
pub fn matrix_bands(likelihood: &[i64], impact: &[i64]) -> Vec<RiskLevelBand> {
    let top = likelihood
        .iter()
        .chain(impact)
        .copied()
        .max()
        .unwrap_or(5)
        .pow(2)
        .max(1);
    let cut = |num: i64, den: i64| ((top * num) / den).max(1);
    let mut bands: Vec<RiskLevelBand> = [(1, 5, "low"), (2, 5, "medium"), (3, 5, "high")]
        .into_iter()
        .map(|(num, den, level)| RiskLevelBand {
            max: cut(num, den),
            level: level.into(),
        })
        .collect();
    bands.push(RiskLevelBand {
        max: RISK_MAX,
        level: "critical".into(),
    });
    bands
}

/// The matrix score: the product of the two axes, which is what the classic matrix plots.
pub fn matrix_score(likelihood: i64, impact: i64) -> i64 {
    likelihood.saturating_mul(impact)
}

// ---------------------------------------------------------------------------------------------
// The model definition
// ---------------------------------------------------------------------------------------------

/// One band of the score ladder: every score up to and including `max` reads as `level`.
/// Bands are kept with the model so each method's own scale has its own cut-offs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct RiskLevelBand {
    #[serde(default = "no_score")]
    pub max: i64,
    #[serde(default = "unknown_level")]
    pub level: String,
}

/// A risk model: which method scores it, and the ladder that method's scores read against.
///
/// One definition shape carries all three methods, because the difference between them is what a
/// risk is asked for, not how a model is stored. A definition naming no method is read as DREAD —
/// the method the platform scored with before there was a choice.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RiskModelDef {
    #[serde(default)]
    pub method: RiskMethod,
    /// DREAD factor keys, in presentation order. Only meaningful for `dread`.
    #[serde(default = "dread_factors")]
    pub factors: Vec<String>,
    /// Likelihood axis values. Only meaningful for `matrix`; absent means the default 1..5 axis,
    /// which is why it is optional rather than defaulted: a stored definition that named one axis
    /// and not the other is not a usable matrix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub likelihood: Option<Vec<i64>>,
    /// Impact axis values, on the same terms as `likelihood`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<Vec<i64>>,
    /// Ascending score bands. Empty falls back to the method's own default ladder.
    #[serde(default)]
    pub bands: Vec<RiskLevelBand>,
}

fn dread_factors() -> Vec<String> {
    DREAD_FACTORS
        .iter()
        .map(|factor| (*factor).to_string())
        .collect()
}

fn no_score() -> i64 {
    14
}

fn unknown_level() -> String {
    "low".into()
}

/// Ordered low → high. The last band is the top of the ladder.
pub const RISK_LEVEL_ORDER: [&str; 4] = ["low", "medium", "high", "critical"];

/// `max_i64` stands in for an open-ended last band.
pub const RISK_MAX: i64 = i64::MAX;

/// The official DREAD ladder over the 5..50 total: low 5-14, medium 15-24, high 25-30, and
/// anything above 30 is critical.
pub fn dread_bands() -> Vec<RiskLevelBand> {
    [
        (14, "low"),
        (24, "medium"),
        (30, "high"),
        (RISK_MAX, "critical"),
    ]
    .into_iter()
    .map(|(max, level)| RiskLevelBand {
        max,
        level: level.into(),
    })
    .collect()
}

impl Default for RiskModelDef {
    fn default() -> Self {
        Self {
            method: RiskMethod::Dread,
            factors: dread_factors(),
            likelihood: None,
            impact: None,
            bands: dread_bands(),
        }
    }
}

impl RiskModelDef {
    pub fn parse(json: &str) -> Self {
        serde_json::from_str(json).unwrap_or_default()
    }

    /// The likelihood axis in force: the stored one, or the default 1..5.
    pub fn likelihood_axis(&self) -> Vec<i64> {
        self.likelihood
            .clone()
            .unwrap_or_else(default_likelihood_axis)
    }

    /// The impact axis in force: the stored one, or the default 1..5.
    pub fn impact_axis(&self) -> Vec<i64> {
        self.impact.clone().unwrap_or_else(default_impact_axis)
    }

    /// A model built for one method, with that method's own axes and default ladder.
    pub fn for_method(method: RiskMethod) -> Self {
        let mut def = Self {
            method,
            ..Self::default()
        };
        def.bands = def.default_bands();
        def
    }

    /// Whether this stored definition can score a risk with its own method. A matrix definition
    /// that names one axis and not the other cannot: the caller falls back to the method's defaults
    /// rather than scoring against an axis the model never declared.
    pub fn usable(&self) -> bool {
        match self.method {
            RiskMethod::Dread => !self.factors.is_empty(),
            RiskMethod::Cvss31 => true,
            RiskMethod::Matrix => match (&self.likelihood, &self.impact) {
                (Some(likelihood), Some(impact)) => !likelihood.is_empty() && !impact.is_empty(),
                _ => false,
            },
        }
    }

    /// The ladder this definition's method uses when the caller supplies none.
    pub fn default_bands(&self) -> Vec<RiskLevelBand> {
        match self.method {
            RiskMethod::Dread => dread_bands(),
            RiskMethod::Cvss31 => cvss31_bands(),
            RiskMethod::Matrix => matrix_bands(&self.likelihood_axis(), &self.impact_axis()),
        }
    }

    /// The normalized definition: a usable factor set or axes, and a usable ladder. Stored
    /// definitions pass through this so an unusable one never reaches the scoring path.
    pub fn normalized(&self) -> Self {
        if !self.usable() {
            return Self::for_method(self.method);
        }
        let mut normalized = self.clone();
        if normalized.bands.is_empty() {
            normalized.bands = normalized.default_bands();
        }
        normalized.bands = self.level_bands();
        normalized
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
            return self.default_bands();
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

// ---------------------------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------------------------

/// One factor's score, as recorded on a DREAD risk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct RiskFactor {
    pub factor: String,
    pub value: i64,
}

/// A submitted breakdown, tagged by method so a stored breakdown is unambiguous on its own: a
/// matrix can be re-labelled by another model's ladder without its numbers changing meaning.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
#[serde(tag = "method")]
pub enum RiskBreakdown {
    #[serde(rename = "dread")]
    Dread { factors: Vec<RiskFactor> },
    #[serde(rename = "cvss_31")]
    Cvss31(Box<Cvss31Metrics>),
    #[serde(rename = "matrix")]
    Matrix { likelihood: i64, impact: i64 },
}

impl RiskBreakdown {
    pub fn method(&self) -> RiskMethod {
        match self {
            Self::Dread { .. } => RiskMethod::Dread,
            Self::Cvss31(_) => RiskMethod::Cvss31,
            Self::Matrix { .. } => RiskMethod::Matrix,
        }
    }
}

/// A scored risk: the number the ladder reads, the normalized breakdown behind it, and the
/// canonical vector string when the method has one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
pub struct ScoredRisk {
    pub score: i64,
    pub breakdown: RiskBreakdown,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
}

/// Scores a submitted breakdown against the model's own method.
///
/// A breakdown for a different method, a missing value, or a value outside the method's range is
/// an error rather than something to clamp: storing a clamped value would record a score the
/// analyst never gave.
pub fn score(def: &RiskModelDef, submitted: &RiskBreakdown) -> Result<ScoredRisk, String> {
    let def = def.normalized();
    if submitted.method() != def.method {
        return Err(format!(
            "breakdown method `{}` does not match the active risk model (`{}`)",
            submitted.method().as_str(),
            def.method.as_str()
        ));
    }
    match submitted {
        RiskBreakdown::Dread { factors } => score_factors(&def, factors),
        RiskBreakdown::Cvss31(metrics) => {
            let base = cvss31_base_score(metrics)?;
            Ok(ScoredRisk {
                score: cvss31_scaled(base),
                vector: metrics.vector().ok(),
                breakdown: RiskBreakdown::Cvss31(metrics.clone()),
            })
        }
        RiskBreakdown::Matrix { likelihood, impact } => score_matrix(&def, *likelihood, *impact),
    }
}

fn score_factors(def: &RiskModelDef, factors: &[RiskFactor]) -> Result<ScoredRisk, String> {
    let expected = &def.factors;
    let mut missing: Vec<&str> = expected
        .iter()
        .map(String::as_str)
        .filter(|factor| !factors.iter().any(|submitted| submitted.factor == *factor))
        .collect();
    let mut unknown: Vec<&str> = factors
        .iter()
        .map(|submitted| submitted.factor.as_str())
        .filter(|factor| !expected.iter().any(|expected| expected == factor))
        .collect();
    missing.sort_unstable();
    unknown.sort_unstable();
    unknown.dedup();
    if !missing.is_empty() {
        return Err(format!("missing risk factors: {}", missing.join(", ")));
    }
    if !unknown.is_empty() {
        return Err(format!("unknown risk factors: {}", unknown.join(", ")));
    }
    let mut scored: Vec<RiskFactor> = Vec::with_capacity(expected.len());
    for factor in expected {
        let value = factors
            .iter()
            .find(|submitted| submitted.factor == *factor)
            .map(|submitted| submitted.value)
            .unwrap_or(DREAD_FACTOR_MIN);
        if !(DREAD_FACTOR_MIN..=DREAD_FACTOR_MAX).contains(&value) {
            return Err(format!(
                "{factor} must be between {DREAD_FACTOR_MIN} and {DREAD_FACTOR_MAX}"
            ));
        }
        scored.push(RiskFactor {
            factor: factor.clone(),
            value,
        });
    }
    Ok(ScoredRisk {
        score: scored.iter().map(|factor| factor.value).sum(),
        breakdown: RiskBreakdown::Dread { factors: scored },
        vector: None,
    })
}

fn score_matrix(def: &RiskModelDef, likelihood: i64, impact: i64) -> Result<ScoredRisk, String> {
    let likelihood_axis = def.likelihood_axis();
    let impact_axis = def.impact_axis();
    if !likelihood_axis.contains(&likelihood) {
        return Err(format!(
            "likelihood must be one of {}",
            axis_list(&likelihood_axis)
        ));
    }
    if !impact_axis.contains(&impact) {
        return Err(format!("impact must be one of {}", axis_list(&impact_axis)));
    }
    Ok(ScoredRisk {
        score: matrix_score(likelihood, impact),
        breakdown: RiskBreakdown::Matrix { likelihood, impact },
        vector: None,
    })
}

fn axis_list(axis: &[i64]) -> String {
    axis.iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The breakdown a rule-generated risk starts from.
///
/// A rule engine knows a severity, not a full breakdown, so each method gets a defensible
/// starting point: DREAD sets every factor to the severity's point on the 1–10 scale; a matrix
/// uses the middle of each axis; CVSS ranks the impact metrics by severity and takes the most
/// exposed reading of the exploitability metrics. The result is recorded as *calculated* rather
/// than judged — the analyst reviews it, because a rule cannot see the scenario's damage or
/// reproducibility directly.
pub fn score_from_severity(def: &RiskModelDef, severity: &str) -> ScoredRisk {
    let def = def.normalized();
    let severity = severity.to_ascii_lowercase();
    match def.method {
        RiskMethod::Dread => {
            let value = match severity.as_str() {
                "critical" => DREAD_FACTOR_MAX,
                "high" => 8,
                "medium" => 6,
                "low" => 4,
                _ => 2,
            };
            let factors: Vec<RiskFactor> = def
                .factors
                .iter()
                .map(|factor| RiskFactor {
                    factor: factor.clone(),
                    value,
                })
                .collect();
            ScoredRisk {
                score: factors.iter().map(|factor| factor.value).sum(),
                breakdown: RiskBreakdown::Dread { factors },
                vector: None,
            }
        }
        RiskMethod::Matrix => {
            let likelihood_axis = def.likelihood_axis();
            let impact_axis = def.impact_axis();
            let mid = |axis: &[i64]| {
                axis.get(axis.len() / 2)
                    .copied()
                    .or_else(|| axis.last().copied())
                    .unwrap_or(1)
            };
            let likelihood = mid(&likelihood_axis);
            let impact = mid(&impact_axis);
            ScoredRisk {
                score: matrix_score(likelihood, impact),
                breakdown: RiskBreakdown::Matrix { likelihood, impact },
                vector: None,
            }
        }
        RiskMethod::Cvss31 => {
            let (c, i, a) = match severity.as_str() {
                "critical" | "high" => ("high", "high", "high"),
                "medium" => ("high", "low", "low"),
                _ => ("low", "none", "none"),
            };
            let metrics = Cvss31Metrics {
                attack_vector: "network".into(),
                attack_complexity: if severity == "critical" {
                    "low".into()
                } else {
                    "high".into()
                },
                privileges_required: if severity == "critical" {
                    "none".into()
                } else {
                    "low".into()
                },
                user_interaction: "none".into(),
                scope: "unchanged".into(),
                confidentiality: c.into(),
                integrity: i.into(),
                availability: a.into(),
            };
            let base = cvss31_base_score(&metrics).unwrap_or(CVSS31_NONE);
            ScoredRisk {
                score: cvss31_scaled(base),
                vector: metrics.vector().ok(),
                breakdown: RiskBreakdown::Cvss31(Box::new(metrics)),
            }
        }
    }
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

/// A stored breakdown's values as a flat map, for callers that report them without matching on
/// the breakdown itself.
pub fn breakdown_values(breakdown: &RiskBreakdown) -> BTreeMap<String, String> {
    match breakdown {
        RiskBreakdown::Dread { factors } => factors
            .iter()
            .map(|factor| (factor.factor.clone(), factor.value.to_string()))
            .collect(),
        RiskBreakdown::Matrix { likelihood, impact } => BTreeMap::from([
            ("likelihood".into(), likelihood.to_string()),
            ("impact".into(), impact.to_string()),
        ]),
        RiskBreakdown::Cvss31(metrics) => CVSS31_METRICS
            .iter()
            .filter_map(|metric| {
                metrics
                    .get(metric.key)
                    .map(|value| (metric.key.to_string(), value.clone()))
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn factors(values: [i64; 5]) -> RiskBreakdown {
        RiskBreakdown::Dread {
            factors: DREAD_FACTORS
                .iter()
                .zip(values)
                .map(|(factor, value)| RiskFactor {
                    factor: (*factor).to_string(),
                    value,
                })
                .collect(),
        }
    }

    fn matrix(likelihood: i64, impact: i64) -> RiskBreakdown {
        RiskBreakdown::Matrix { likelihood, impact }
    }

    fn cvss(overrides: &[(&str, &str)]) -> RiskBreakdown {
        let mut metrics = Cvss31Metrics {
            attack_vector: "network".into(),
            attack_complexity: "low".into(),
            privileges_required: "none".into(),
            user_interaction: "none".into(),
            scope: "unchanged".into(),
            confidentiality: "high".into(),
            integrity: "high".into(),
            availability: "high".into(),
        };
        for (key, value) in overrides {
            match *key {
                "attack_vector" => metrics.attack_vector = (*value).into(),
                "attack_complexity" => metrics.attack_complexity = (*value).into(),
                "privileges_required" => metrics.privileges_required = (*value).into(),
                "user_interaction" => metrics.user_interaction = (*value).into(),
                "scope" => metrics.scope = (*value).into(),
                "confidentiality" => metrics.confidentiality = (*value).into(),
                "integrity" => metrics.integrity = (*value).into(),
                "availability" => metrics.availability = (*value).into(),
                other => panic!("unknown metric {other}"),
            }
        }
        RiskBreakdown::Cvss31(Box::new(metrics))
    }

    /// Parses the vectors the CVSS tests use, so the fixtures read like the specification. The
    /// engine's own reader is what does the work, so the fixtures cannot drift from it.
    fn from_vector(vector: &str) -> Cvss31Metrics {
        Cvss31Metrics::from_vector(vector).unwrap_or_else(|error| panic!("{vector}: {error}"))
    }

    #[test]
    fn a_pasted_vector_is_read_back_and_round_trips() {
        // The four specification examples, plus the order-independence a hand-written vector has.
        for vector in [
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
            "CVSS:3.1/AV:P/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H",
        ] {
            let metrics = Cvss31Metrics::from_vector(vector).expect(vector);
            assert_eq!(metrics.vector().unwrap(), vector);
        }
        // Case-insensitive codes, a trailing slash, and any metric order all read the same.
        let reordered =
            Cvss31Metrics::from_vector("cvss:3.1/A:H/av:n/AC:l/pr:n/ui:n/s:u/c:h/i:h/").unwrap();
        assert_eq!(
            reordered.vector().unwrap(),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        );
    }

    #[test]
    fn a_pasted_vector_that_cannot_be_scored_says_what_is_wrong() {
        // No prefix at all.
        let error = Cvss31Metrics::from_vector("AV:N/AC:L").unwrap_err();
        assert!(error.contains("CVSS:3.1/"), "{error}");
        // An unknown metric, an unknown value, a missing metric, and a duplicated one.
        let error = Cvss31Metrics::from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:Q")
            .unwrap_err();
        assert!(error.contains("XX"), "{error}");
        let error =
            Cvss31Metrics::from_vector("CVSS:3.1/AV:satellite/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
                .unwrap_err();
        assert!(error.contains("AV"), "{error}");
        let error =
            Cvss31Metrics::from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H").unwrap_err();
        assert!(error.contains("missing A"), "{error}");
        let error = Cvss31Metrics::from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:L")
            .unwrap_err();
        assert!(error.contains("more than once"), "{error}");
    }

    #[test]
    fn the_default_model_is_dread() {
        let def = RiskModelDef::default();
        assert_eq!(def.method, RiskMethod::Dread);
        assert_eq!(def.factors, dread_factors());
        assert_eq!(
            def.level_bands()
                .into_iter()
                .map(|band| (band.max, band.level))
                .collect::<Vec<_>>(),
            vec![
                (14, "low".into()),
                (24, "medium".into()),
                (30, "high".into()),
                (RISK_MAX, "critical".into()),
            ]
        );
    }

    #[test]
    fn a_dread_total_is_the_sum_of_its_factors_and_covers_every_band() {
        assert_eq!(
            score(&RiskModelDef::default(), &factors([1, 1, 1, 1, 1]))
                .unwrap()
                .score,
            5
        );
        assert_eq!(
            score(&RiskModelDef::default(), &factors([10; 5]))
                .unwrap()
                .score,
            50
        );
        let def = RiskModelDef::default();
        for (score, level) in [
            (5, "low"),
            (14, "low"),
            (15, "medium"),
            (24, "medium"),
            (25, "high"),
            (30, "high"),
            (31, "critical"),
            (50, "critical"),
        ] {
            assert_eq!(risk_level(&def, score), level, "score {score}");
        }
    }

    #[test]
    fn a_dread_factor_outside_one_to_ten_is_rejected_rather_than_clamped() {
        let error = score(&RiskModelDef::default(), &factors([11, 1, 1, 1, 1])).unwrap_err();
        assert!(error.contains("damage"), "{error}");
        assert!(error.contains("between 1 and 10"), "{error}");
    }

    #[test]
    fn the_matrix_method_keeps_the_classic_product_and_its_own_ladder() {
        let def = RiskModelDef::for_method(RiskMethod::Matrix);
        assert_eq!(
            def.level_bands()
                .into_iter()
                .map(|band| band.max)
                .collect::<Vec<_>>(),
            vec![5, 10, 15, RISK_MAX],
            "the default 5x5 ladder"
        );
        assert_eq!(score(&def, &matrix(4, 4)).unwrap().score, 16);
        assert_eq!(score(&def, &matrix(5, 5)).unwrap().score, 25);
        for (score, level) in [
            (1, "low"),
            (5, "low"),
            (6, "medium"),
            (10, "medium"),
            (11, "high"),
            (15, "high"),
            (16, "critical"),
            (25, "critical"),
        ] {
            assert_eq!(risk_level(&def, score), level, "score {score}");
        }
    }

    #[test]
    fn a_compact_matrix_scales_its_ladder_to_its_own_axes() {
        let compact = RiskModelDef {
            method: RiskMethod::Matrix,
            likelihood: Some(vec![1, 2, 3]),
            impact: Some(vec![1, 2, 3]),
            bands: vec![],
            ..RiskModelDef::default()
        };
        assert_eq!(score(&compact, &matrix(3, 3)).unwrap().score, 9);
        assert_eq!(risk_level(&compact, 9), "critical");
        assert_eq!(risk_level(&compact, 1), "low");
    }

    #[test]
    fn an_axis_value_outside_the_matrix_is_rejected_with_the_axis_named() {
        let def = RiskModelDef::for_method(RiskMethod::Matrix);
        let error = score(&def, &matrix(9, 3)).unwrap_err();
        assert!(error.contains("likelihood"), "{error}");
        assert!(error.contains("1, 2, 3, 4, 5"), "{error}");
        let error = score(&def, &matrix(3, 0)).unwrap_err();
        assert!(error.contains("impact"), "{error}");
    }

    #[test]
    fn the_cvss_base_score_matches_the_published_examples() {
        // Vectors and scores taken from the CVSS v3.1 specification's worked examples.
        let cases: [(&str, f64); 4] = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L", 3.8),
            ("CVSS:3.1/AV:P/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H", 6.9),
        ];
        for (vector, expected) in cases {
            let metrics = from_vector(vector);
            let base = cvss31_base_score(&metrics).unwrap();
            assert!(
                (base - expected).abs() < 0.05,
                "{vector}: expected {expected}, got {base}"
            );
            assert_eq!(metrics.vector().unwrap(), vector);
            // Those published scores are in different severity bands, and the ladder agrees.
            let level = risk_level(
                &RiskModelDef::for_method(RiskMethod::Cvss31),
                cvss31_scaled(base),
            );
            let expected_level = match expected {
                value if value >= 9.0 => "critical",
                value if value >= 7.0 => "high",
                value if value >= 4.0 => "medium",
                _ => "low",
            };
            assert_eq!(level, expected_level, "{vector}");
        }
    }

    #[test]
    fn a_cvss_score_of_zero_impact_is_zero_whatever_the_exploitability() {
        let def = RiskModelDef::for_method(RiskMethod::Cvss31);
        let scored = score(
            &def,
            &cvss(&[
                ("confidentiality", "none"),
                ("integrity", "none"),
                ("availability", "none"),
            ]),
        )
        .unwrap();
        assert_eq!(scored.score, 0);
        assert_eq!(risk_level(&def, 0), "low");
    }

    #[test]
    fn cvss_severity_bands_follow_the_specification() {
        let def = RiskModelDef::for_method(RiskMethod::Cvss31);
        for (score, level) in [
            (0, "low"),
            (39, "low"),
            (40, "medium"),
            (69, "medium"),
            (70, "high"),
            (89, "high"),
            (90, "critical"),
            (100, "critical"),
        ] {
            assert_eq!(risk_level(&def, score), level, "scaled score {score}");
        }
        assert_eq!(risk_level(&def, cvss31_scaled(7.5)), "high");
        assert_eq!(risk_level(&def, cvss31_scaled(6.1)), "medium");
        // The scaled score keeps the published value: 9.8 is 98, not 100.
        assert_eq!(cvss31_scaled(9.8), 98);
    }

    #[test]
    fn an_unknown_cvss_value_is_rejected_with_the_metric_named() {
        let def = RiskModelDef::for_method(RiskMethod::Cvss31);
        let error = score(&def, &cvss(&[("attack_vector", "satellite")])).unwrap_err();
        assert!(error.contains("attack_vector"), "{error}");
        let error = score(&def, &cvss(&[("scope", "sideways")])).unwrap_err();
        assert!(error.contains("scope"), "{error}");
    }

    #[test]
    fn a_breakdown_for_another_method_is_rejected() {
        let dread = RiskModelDef::default();
        let error = score(&dread, &matrix(3, 3)).unwrap_err();
        assert!(error.contains("does not match"), "{error}");
        let cvss_def = RiskModelDef::for_method(RiskMethod::Cvss31);
        let error = score(&cvss_def, &factors([1, 1, 1, 1, 1])).unwrap_err();
        assert!(error.contains("does not match"), "{error}");
    }

    #[test]
    fn a_severity_becomes_a_scorable_estimate_in_every_method() {
        for method in [RiskMethod::Dread, RiskMethod::Cvss31, RiskMethod::Matrix] {
            let def = RiskModelDef::for_method(method);
            for severity in ["critical", "high", "medium", "low", "informational"] {
                let estimated = score_from_severity(&def, severity);
                assert_eq!(
                    estimated.breakdown.method(),
                    method,
                    "{severity} for {method:?}"
                );
                let rescored = score(&def, &estimated.breakdown)
                    .unwrap_or_else(|error| panic!("{severity} for {method:?}: {error}"));
                assert_eq!(rescored.score, estimated.score, "{severity} for {method:?}");
            }
        }
    }

    #[test]
    fn a_matrix_estimate_uses_the_middle_of_each_axis() {
        let def = RiskModelDef::for_method(RiskMethod::Matrix);
        let estimated = score_from_severity(&def, "high");
        assert_eq!(
            estimated.breakdown,
            RiskBreakdown::Matrix {
                likelihood: 3,
                impact: 3
            }
        );
        assert_eq!(estimated.score, 9);
    }

    #[test]
    fn a_dread_severity_estimate_never_reads_lower_than_its_own_label() {
        let def = RiskModelDef::default();
        for severity in ["critical", "high", "medium", "low"] {
            let estimated = score_from_severity(&def, severity);
            let level = risk_level(&def, estimated.score);
            assert!(
                RISK_LEVEL_ORDER
                    .iter()
                    .position(|known| *known == level)
                    .unwrap_or(0)
                    >= RISK_LEVEL_ORDER
                        .iter()
                        .position(|known| *known == severity)
                        .unwrap_or(0),
                "{severity} arrived as {level}"
            );
        }
    }

    #[test]
    fn stored_bands_are_sorted_de_duplicated_and_open_ended() {
        let def = RiskModelDef {
            bands: vec![
                RiskLevelBand {
                    max: 10,
                    level: "low".into(),
                },
                RiskLevelBand {
                    max: 40,
                    level: "critical".into(),
                },
                RiskLevelBand {
                    max: 20,
                    level: "medium".into(),
                },
                RiskLevelBand {
                    max: 20,
                    level: "ignored".into(),
                },
            ],
            ..RiskModelDef::default()
        };
        let levels: Vec<(i64, String)> = def
            .level_bands()
            .into_iter()
            .map(|band| (band.max, band.level))
            .collect();
        assert_eq!(
            levels,
            vec![
                (10, "low".into()),
                (20, "medium".into()),
                (RISK_MAX, "critical".into()),
            ]
        );
        assert_eq!(risk_level(&def, 45), "critical");
    }

    #[test]
    fn a_stored_ladder_with_no_usable_rows_falls_back_to_the_method_ladder() {
        let def = RiskModelDef {
            bands: vec![RiskLevelBand {
                max: 20,
                level: "  ".into(),
            }],
            ..RiskModelDef::default()
        };
        assert_eq!(def.level_bands(), dread_bands());
    }

    #[test]
    fn a_custom_ladder_is_honoured_for_any_method() {
        let def = RiskModelDef {
            method: RiskMethod::Matrix,
            bands: vec![
                RiskLevelBand {
                    max: 5,
                    level: "low".into(),
                },
                RiskLevelBand {
                    max: 12,
                    level: "critical".into(),
                },
            ],
            ..RiskModelDef::for_method(RiskMethod::Matrix)
        };
        assert_eq!(risk_level(&def, 6), "critical");
        assert_eq!(risk_level(&def, 5), "low");
    }

    #[test]
    fn a_definition_without_a_method_is_read_as_dread() {
        // The single-method era stored DREAD definitions with no `method` key.
        let stored = RiskModelDef::parse(
            r#"{"factors":["damage","reproducibility","exploitability","affected_users","discoverability"]}"#,
        );
        assert_eq!(stored.method, RiskMethod::Dread);
        assert!(stored.usable());
        assert_eq!(risk_level(&stored.normalized(), 31), "critical");
    }

    #[test]
    fn a_matrix_definition_missing_an_axis_normalizes_to_its_method_defaults() {
        let stored = RiskModelDef::parse(r#"{"method":"matrix","likelihood":[1,2,3]}"#);
        assert!(!stored.usable());
        assert_eq!(
            stored.normalized().likelihood_axis(),
            default_likelihood_axis(),
            "an unusable definition falls back to the method's own defaults"
        );
        assert_eq!(
            stored.normalized().method,
            RiskMethod::Matrix,
            "normalizing must not change which method the model scores with"
        );
    }

    #[test]
    fn a_breakdown_reports_its_own_method() {
        assert_eq!(factors([1, 2, 3, 4, 5]).method(), RiskMethod::Dread);
        assert_eq!(matrix(2, 2).method(), RiskMethod::Matrix);
        assert_eq!(cvss(&[]).method(), RiskMethod::Cvss31);
    }

    #[test]
    fn a_breakdown_reports_its_values_as_a_flat_map() {
        let values = breakdown_values(&factors([1, 2, 3, 4, 5]));
        assert_eq!(values.get("damage"), Some(&"1".to_string()));
        assert_eq!(values.get("discoverability"), Some(&"5".to_string()));
        let values = breakdown_values(&matrix(4, 3));
        assert_eq!(values.get("likelihood"), Some(&"4".to_string()));
        assert_eq!(values.get("impact"), Some(&"3".to_string()));
        let values = breakdown_values(&cvss(&[]));
        assert_eq!(values.get("attack_vector"), Some(&"network".to_string()));
        assert_eq!(values.len(), CVSS31_METRICS.len());
    }
}
