//! Running scripts in an isolated world, userscript-style.
//!
//! [`ScriptManager`] owns the scripts and drives one install per trigger:
//! create a fresh world, install the `Troll8` API object plus `unsafeWindow`,
//! then run every script whose `@run-at` phase and `@match` rules select it
//! for this URL. Per-script failures are captured into the report, never
//! propagated: one broken script must not take down the rest.
//!
//! A world plus its scripts live and die inside a single scope (see the
//! `Engine` trait's design rule 5). Re-running `install` for a later trigger
//! builds a new world; keeping one world alive across navigations awaits
//! hook-based entry and is outside this crate.

use std::path::Path;
use std::sync::Arc;

use troll8_core::{Engine, Handle, Result, Scope};

use crate::api::{ExtraFn, install_api};
use crate::meta::{RunAt, Script, load_dir};

/// What one install did, per script.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallReport {
	/// Names of scripts that ran to completion, in run order.
	pub ran: Vec<String>,
	/// Names skipped by phase or URL gating, in script order.
	pub skipped: Vec<String>,
	/// Scripts that threw, with the engine-formatted message.
	pub failed: Vec<(String, String)>,
}

impl InstallReport {
	pub fn ok(&self) -> bool {
		self.failed.is_empty()
	}
}

/// Owns scripts and installs them into isolated worlds.
pub struct ScriptManager<E> {
	engine: Arc<E>,
	scripts: Vec<Script>,
}

impl<E: Engine + 'static> ScriptManager<E> {
	pub fn new(engine: Arc<E>) -> Self {
		ScriptManager { engine, scripts: Vec::new() }
	}

	pub fn engine(&self) -> &Arc<E> {
		&self.engine
	}

	pub fn add_script(&mut self, script: Script) {
		self.scripts.push(script);
	}

	pub fn scripts(&self) -> &[Script] {
		&self.scripts
	}

	/// Load every `.js` file in `dir` (see [`load_dir`]); returns how many.
	pub fn load_dir(&mut self, dir: &Path) -> std::io::Result<usize> {
		let loaded = load_dir(dir)?;
		let count = loaded.len();
		self.scripts.extend(loaded);
		Ok(count)
	}

	/// Build a world for this trigger and run what is due.
	///
	/// `page_window` is the page's `window` handle, valid in `scope`; it is
	/// exposed inside the world as `unsafeWindow`. `extras` are
	/// backend-provided natives (e.g. `getBoundThis`) installed next to the
	/// built-ins. World/API failures abort with `Err`; per-script throws land
	/// in [`InstallReport::failed`].
	pub fn install(
		&self,
		scope: &Scope<'_>,
		page_window: Handle,
		phase: RunAt,
		url: &str,
		extras: Vec<ExtraFn>,
	) -> Result<InstallReport> {
		let world = self.engine.create_world(scope)?;
		install_api(&self.engine, scope, &world, page_window, extras)?;
		let mut report = InstallReport::default();
		for script in &self.scripts {
			if !script.runs_in(phase, url) {
				report.skipped.push(script.name.clone());
				continue;
			}
			match self.engine.eval_in(scope, &world, &script.source) {
				Ok(_) => report.ran.push(script.name.clone()),
				Err(e) => report.failed.push((script.name.clone(), e.to_string())),
			}
		}
		Ok(report)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::mock::MockEngine;

	fn script(name: &str, header: &str, body: &str) -> Script {
		Script::from_source(format!("{name}.js"), format!("{header}{body}"))
	}

	#[test]
	fn runs_due_scripts_in_order_and_reports_the_rest() {
		let engine = Arc::new(MockEngine::new());
		let mut manager = ScriptManager::new(Arc::clone(&engine));
		manager.add_script(script("a", "// ==UserScript==\n// @run-at document-end\n// ==/UserScript==\n", "A;\n"));
		manager.add_script(script("b", "// ==UserScript==\n// @run-at document-start\n// ==/UserScript==\n", "B;\n"));
		manager.add_script(script(
			"c",
			"// ==UserScript==\n// @match *://other.org/*\n// ==/UserScript==\n",
			"C;\n",
		));
		manager.add_script(script("d", "", "THROW bang;\n"));

		let scope = engine.enter().unwrap();
		let page_window = engine.make_object(&scope).unwrap();
		let report = manager
			.install(&scope, page_window, RunAt::End, "https://www.example.com/game", Vec::new())
			.unwrap();

		assert_eq!(report.ran, vec!["a.js"]);
		assert!(report.failed.iter().any(|(name, _)| name == "d.js"));
		assert_eq!(report.skipped, vec!["b.js", "c.js"]);
		assert!(!report.ok());

		// Only due scripts reached the engine, in script order.
		let evals = engine.eval_sources();
		assert_eq!(evals.len(), 2);
		assert!(evals[0].ends_with("A;\n"));
		assert!(evals[1].contains("THROW"));

		// One world per install; unsafeWindow is the page window.
		assert_eq!(engine.worlds_created(), 1);
		let world_global = engine.handle_from_id(&scope, engine.last_world_global_id().unwrap());
		let exposed = engine.value_id_set_on(world_global, crate::api::UNSAFE_WINDOW).unwrap();
		assert_eq!(exposed, engine.handle_id(page_window));
	}

	#[test]
	fn world_failure_aborts_before_anything_runs() {
		let engine = Arc::new(MockEngine::new());
		engine.fail_create_world.store(true, std::sync::atomic::Ordering::SeqCst);
		let mut manager = ScriptManager::new(Arc::clone(&engine));
		manager.add_script(script("a", "", "A;\n"));

		let scope = engine.enter().unwrap();
		let page_window = engine.make_object(&scope).unwrap();
		let err = manager.install(&scope, page_window, RunAt::End, "https://x.example/", Vec::new()).unwrap_err();
		assert!(matches!(err, troll8_core::EngineError::Internal(_)), "{err:?}");
		assert!(engine.eval_sources().is_empty());
	}
}
