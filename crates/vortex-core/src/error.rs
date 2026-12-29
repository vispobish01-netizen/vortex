use thiserror::Error;

pub type Result<T, E = VortexError> = std::result::Result<T, E>;

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum VortexError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    #[error("toml decode error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("toml encode error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("url error: {0}")]
    Url(#[from] url::ParseError),

    #[error("network error: {0}")]
    Network(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("ipc error: {0}")]
    Ipc(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("backend error: {0}")]
    Backend(String),

    #[error("privilege error: {0}")]
    Privilege(String),

    #[error("process error: {0}")]
    Process(String),
}

pub(crate) trait ResultExt<T> {
    fn err_ctx(self, variant: fn(String) -> VortexError, msg: impl std::fmt::Display) -> Result<T>;
}

impl<T, E: std::fmt::Display> ResultExt<T> for std::result::Result<T, E> {
    fn err_ctx(self, variant: fn(String) -> VortexError, msg: impl std::fmt::Display) -> Result<T> {
        self.map_err(|e| variant(format!("{msg}: {e}")))
    }
}
