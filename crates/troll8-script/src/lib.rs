//! Userscript-style script execution: isolated worlds with `unsafeWindow`.
//!
//! Scripts run in a fresh world (a new context whose global the page can
//! never reach — the extensions/userscripts model), while the page's real
//! `window` is exposed inside that world as `unsafeWindow`, alongside the
//! `Troll8` API object. Everything here is written against
//! [`troll8_core::Engine`], so the orchestration is backend-independent and
//! fully covered by tests using a mock engine.
//!
//! Backend-specific natives the trait cannot express (today: `getBoundThis`,
//! which needs a raw heap read plus table layout) are supplied by the
//! backend as [`ExtraFn`] at install time.
//!
//! # What this crate does not do
//!
//! Entering the isolate in the target process (hook-based entry) is outside
//! these walls: `install` takes an already-entered scope. Likewise a world
//! lives and dies inside one scope — per-navigation persistence is future
//! work once entry exists.

pub mod api;
pub mod manager;
pub mod meta;

#[cfg(test)]
pub(crate) mod mock;

pub use api::{API_OBJECT, UNSAFE_WINDOW, Callback, ExtraFn, install_api};
pub use manager::{InstallReport, ScriptManager};
pub use meta::{Metadata, RunAt, Script, load_dir, matches_url};
