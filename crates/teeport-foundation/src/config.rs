//! Closed public TOML configuration. Parsing performs no I/O or substitution.

use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    str::FromStr,
};

use serde::{de, Deserialize, Deserializer};
use thiserror::Error;

use crate::{
    limits::{LimitError, Limits},
    policy::{PolicyDigest, SchemaVersion},
};

pub const MAX_CONFIG_BYTES: usize = 1_048_576;
pub const MAX_CONFIG_ROUTES: usize = 256;
pub const MAX_LISTENERS: usize = 32;
pub const DEFAULT_MEMORY_BUDGET_BYTES: u64 = 2_147_483_648;
pub const DEFAULT_MEMORY_HEADROOM_BYTES: u64 = 536_870_912;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ConfigError {
    #[error("config_size_exceeded")]
    SizeExceeded,
    #[error("config_encoding_invalid")]
    Encoding,
    #[error("config_syntax_invalid")]
    Syntax,
    #[error("config_listener_invalid")]
    Listener,
    #[error("config_path_invalid")]
    Path,
    #[error("config_identifier_invalid")]
    Identifier,
    #[error("config_route_invalid")]
    Route,
    #[error("config_route_unknown")]
    RouteUnknown,
    #[error("config_estimator_unknown")]
    EstimatorUnknown,
    #[error("config_limits_invalid")]
    Limits,
}

impl From<LimitError> for ConfigError {
    fn from(_: LimitError) -> Self {
        Self::Limits
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Identifier(String);

impl Identifier {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Identifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Identifier")
    }
}

impl FromStr for Identifier {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        {
            return Err(ConfigError::Identifier);
        }
        Ok(Self(value.to_owned()))
    }
}

impl<'de> Deserialize<'de> for Identifier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
pub enum ClockHealthSource {
    #[default]
    #[serde(rename = "linux-adjtimex")]
    LinuxAdjtimex,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
pub enum Protocol {
    #[serde(rename = "venice-legacy")]
    VeniceLegacy,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub alias: Identifier,
    pub protocol: Protocol,
    pub policy_route: Identifier,
    pub context_tokens: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub token_estimator: Identifier,
}

/// Reviewed token ceilings supplied by the separate policy owner.
///
/// Constructing this value does not establish authenticity or eligibility.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedRouteLimits {
    pub policy_route: Identifier,
    pub protocol: Protocol,
    pub context_tokens: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

fn default_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([127, 0, 0, 1], 8787))]
}

fn deserialize_listen<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<SocketAddr>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .map(|value| parse_listener(value).map_err(de::Error::custom))
        .collect()
}

fn default_floor_path() -> PathBuf {
    PathBuf::from("/var/lib/teeport-policy/floor.json")
}

fn default_budget() -> u64 {
    DEFAULT_MEMORY_BUDGET_BYTES
}

fn default_headroom() -> u64 {
    DEFAULT_MEMORY_HEADROOM_BYTES
}

/// Public configuration data. `parse` validates local structure, not policy
/// authenticity. Call `validate_route_references` after loading reviewed policy
/// and the build's estimator registry; neither operation authorizes inference.
///
/// Avoid formatting the configuration: paths and identifiers are intentionally
/// omitted from its Debug implementation.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: SchemaVersion,
    #[serde(default = "default_listen", deserialize_with = "deserialize_listen")]
    pub listen: Vec<SocketAddr>,
    pub policy_file: PathBuf,
    pub policy_sha256: PolicyDigest,
    #[serde(default = "default_floor_path")]
    pub policy_epoch_floor_file: PathBuf,
    #[serde(default)]
    pub clock_health: ClockHealthSource,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default = "default_budget")]
    pub memory_budget_bytes: u64,
    #[serde(default = "default_headroom")]
    pub memory_headroom_bytes: u64,
    #[serde(default)]
    pub runtime: Option<RuntimeConfig>,
}

/// Public immutable implementation inputs. These contain no credentials.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub schema_version: SchemaVersion,
    pub artifacts: Vec<RuntimeArtifact>,
    pub schema_launcher: PublicArtifact,
    pub schema_worker: PublicArtifact,
    #[serde(default)]
    pub images: Vec<RuntimeImage>,
    #[serde(default)]
    pub admission_launcher: Option<PublicArtifact>,
    #[serde(default)]
    pub admission_worker: Option<PublicArtifact>,
    #[serde(default)]
    pub admission_config: Option<PublicArtifact>,
    #[serde(default)]
    pub intel_collateral: Option<PublicArtifact>,
    #[serde(default)]
    pub gpu_helpers: Vec<GpuHelper>,
}

/// Public package identities for the root-managed, isolated local GPU appraiser.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GpuHelper {
    pub enrollment: PublicArtifact,
    pub launcher: PublicArtifact,
    pub worker: PublicArtifact,
    pub configuration: PublicArtifact,
    pub worker_socket: PathBuf,
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PublicArtifact {
    pub path: PathBuf,
    pub sha256: PolicyDigest,
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeArtifact {
    pub kind: ArtifactKind,
    pub path: PathBuf,
    pub sha256: PolicyDigest,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    Approval,
    TrustBundle,
    Verifier,
    ClaimMapping,
    MeasurementProfile,
    KeyCustodyProfile,
    ServingPathProfile,
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeImage {
    pub os_image_sha256: PolicyDigest,
    pub files: Vec<RuntimeImageFile>,
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeImageFile {
    pub name: String,
    pub artifact: PublicArtifact,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Config")
    }
}

fn validate_path(path: &Path) -> Result<(), ConfigError> {
    let value = path.to_str().ok_or(ConfigError::Path)?;
    if !path.is_absolute()
        || value.len() > 4096
        || value.bytes().any(|byte| byte.is_ascii_control())
        || path.file_name().is_none()
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(ConfigError::Path);
    }
    Ok(())
}

/// Parses numeric addresses only, with no DNS lookup. IPv6 spellings normalize
/// before uniqueness checks. Every IPv4-mapped IPv6 address is rejected.
pub fn parse_listener(value: &str) -> Result<SocketAddr, ConfigError> {
    if value.len() > 64 || value.contains('%') {
        return Err(ConfigError::Listener);
    }
    let address: SocketAddr = value.parse().map_err(|_| ConfigError::Listener)?;
    validate_listener(address)
}

fn validate_listener(address: SocketAddr) -> Result<SocketAddr, ConfigError> {
    if address.port() == 0 {
        return Err(ConfigError::Listener);
    }
    if let SocketAddr::V6(ip) = address {
        if ip.scope_id() != 0 || ip.flowinfo() != 0 {
            return Err(ConfigError::Listener);
        }
    }
    match address.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => Ok(address),
        IpAddr::V6(ip) if ip.is_loopback() && ip.to_ipv4_mapped().is_none() => Ok(address),
        _ => Err(ConfigError::Listener),
    }
}

impl Config {
    pub fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::SizeExceeded);
        }
        let source = std::str::from_utf8(bytes).map_err(|_| ConfigError::Encoding)?;
        // The parser's bounded recursion remains enabled. Closed records also
        // prevent accepting arbitrary nested configuration data.
        let config: Self = toml::from_str(source).map_err(|_| ConfigError::Syntax)?;
        config.validate()?;
        Ok(config)
    }

    pub fn listeners(&self) -> Result<Vec<SocketAddr>, ConfigError> {
        if self.listen.is_empty() || self.listen.len() > MAX_LISTENERS {
            return Err(ConfigError::Listener);
        }
        let mut unique = HashSet::new();
        self.listen
            .iter()
            .map(|value| {
                let address = validate_listener(*value)?;
                if !unique.insert(address) {
                    return Err(ConfigError::Listener);
                }
                Ok(address)
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.listeners()?;
        validate_path(&self.policy_file)?;
        validate_path(&self.policy_epoch_floor_file)?;
        self.limits
            .validate_memory(self.memory_budget_bytes, self.memory_headroom_bytes)?;
        if self.routes.len() > MAX_CONFIG_ROUTES {
            return Err(ConfigError::Route);
        }
        let mut aliases = HashSet::new();
        let mut policy_routes = HashSet::new();
        for route in &self.routes {
            if !aliases.insert(&route.alias)
                || !policy_routes.insert(&route.policy_route)
                || route.context_tokens == 0
                || route.input_tokens == 0
                || route.output_tokens == 0
                || route.input_tokens > route.context_tokens
                || route.output_tokens > route.context_tokens
                || route.context_tokens > self.limits.context_tokens
                || route.output_tokens > self.limits.output_tokens
            {
                return Err(ConfigError::Route);
            }
        }
        Ok(())
    }

    /// Rejects unknown routes/estimators and attempts to widen reviewed budgets.
    /// The registries must come from policy and the pinned build, not discovery.
    pub fn validate_route_references(
        &self,
        reviewed: &[ReviewedRouteLimits],
        estimators: &[Identifier],
    ) -> Result<(), ConfigError> {
        self.validate()?;
        if reviewed.len() > MAX_CONFIG_ROUTES {
            return Err(ConfigError::Route);
        }
        let mut ids = HashSet::new();
        if reviewed.iter().any(|route| {
            !ids.insert(&route.policy_route)
                || route.context_tokens == 0
                || route.input_tokens == 0
                || route.output_tokens == 0
                || route.input_tokens > route.context_tokens
                || route.output_tokens > route.context_tokens
        }) {
            return Err(ConfigError::Route);
        }
        for route in &self.routes {
            let policy = reviewed
                .iter()
                .find(|policy| policy.policy_route == route.policy_route)
                .ok_or(ConfigError::RouteUnknown)?;
            if !estimators.contains(&route.token_estimator) {
                return Err(ConfigError::EstimatorUnknown);
            }
            if route.protocol != policy.protocol
                || route.context_tokens > policy.context_tokens
                || route.input_tokens > policy.input_tokens
                || route.output_tokens > policy.output_tokens
            {
                return Err(ConfigError::Route);
            }
        }
        Ok(())
    }
}
