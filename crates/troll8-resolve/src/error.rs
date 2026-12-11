use std::fmt;

/// Errors that the resolver can produce while turning a module into addresses.
///
/// Every variant carries the *symbol key* it happened on. A resolution failure
/// in a game process is almost always one of two things: the module is not the
/// build you have a table for, or the key simply does not exist in this
/// engine. Both need to be distinguishable, hence the structured variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
	/// The key is absent from the table and no fallback could locate it.
	NotFound { key: String },
	/// A signature matched more than once; we refuse to guess.
	Ambiguous { key: String, hits: usize },
	/// Resolved, but to an address that cannot be called (not code, no function
	/// entry, points at a data import, ...).
	NotCallable { key: String, reason: String },
	/// The table on disk was generated for a different build than the module in
	/// memory. Refusing here is the whole point of the identity check.
	IdentityMismatch { field: String, expected: String, actual: String },
	/// Truncated file, hand-corrupted header, bad magic.
	Malformed(String),
	/// The operation is not possible on this engine at all.
	Unsupported { key: String, reason: String },
}

impl Error {
	pub fn key(&self) -> Option<&str> {
		match self {
			Error::NotFound { key }
			| Error::Ambiguous { key, .. }
			| Error::NotCallable { key, .. }
			| Error::Unsupported { key, .. } => Some(key),
			Error::IdentityMismatch { .. } | Error::Malformed(_) => None,
		}
	}

	pub fn malformed(msg: impl Into<String>) -> Self {
		Error::Malformed(msg.into())
	}
}

impl fmt::Display for Error {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Error::NotFound { key } => write!(f, "symbol `{key}` not found"),
			Error::Ambiguous { key, hits } => {
				write!(f, "signature for `{key}` matched {hits} times, refusing to guess")
			}
			Error::NotCallable { key, reason } => write!(f, "symbol `{key}` resolved but unusable: {reason}"),
			Error::IdentityMismatch { field, expected, actual } => {
				write!(f, "table is for a different build: {field} is {expected}, module has {actual}")
			}
			Error::Malformed(msg) => write!(f, "malformed module: {msg}"),
			Error::Unsupported { key, reason } => write!(f, "`{key}` unsupported on this engine: {reason}"),
		}
	}
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
