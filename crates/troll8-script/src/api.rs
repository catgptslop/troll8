//! The `Troll8` object installed on every script world's global, plus the
//! `unsafeWindow` reference to the page's real window.
//!
//! Each API function is a native closure built on the [`Engine`] trait, so
//! this entire module works against any backend (and against the mock engine
//! in tests) the moment the backend implements the half-dozen ops used here.
//! Backend-specific natives that the trait cannot express — `getBoundThis`,
//! which needs a raw heap read plus table layout — arrive as [`ExtraFn`] and
//! are installed the same way.
//!
//! Note: `API_scratchdown.d.ts` declares `getHiddenProperty` as returning
//! `void`; the implementation below returns the value (or `undefined`), which
//! is the only behaviour that makes a getter useful.

use std::sync::Arc;

use troll8_core::{CallArgs, Engine, EngineError, Handle, Result, Scope, World};

/// Name under which the page's window is exposed inside script worlds.
/// (Tampermonkey/Greasemonkey convention; scripts must treat it as hostile —
/// the page can redefine anything reachable through it.)
pub const UNSAFE_WINDOW: &str = "unsafeWindow";
/// Name of the API object on the world's global.
pub const API_OBJECT: &str = "Troll8";

/// A backend-provided native function installed next to the built-ins.
pub struct ExtraFn {
	pub name: &'static str,
	pub callback: Box<Callback>,
}

/// Native callback shape, matching [`Engine::create_function`].
pub type Callback = dyn Fn(&Scope<'_>, &CallArgs) -> Result<Handle> + Send + Sync;

fn need_arg(args: &CallArgs, index: usize, what: &str) -> Result<Handle> {
	args.get(index).ok_or_else(|| EngineError::Internal(format!("{what} needs argument {index}")))
}

fn arg_string<E: Engine>(engine: &E, scope: &Scope<'_>, args: &CallArgs, index: usize, what: &str) -> Result<String> {
	let handle = need_arg(args, index, what)?;
	engine.coerce_string(scope, handle)
}

fn undefined_or<E: Engine>(engine: &E, scope: &Scope<'_>, value: Option<Handle>) -> Result<Handle> {
	match value {
		Some(handle) => Ok(handle),
		None => engine.make_undefined(scope),
	}
}

/// Install `Troll8` (built-ins plus `extras`) and `unsafeWindow` on the
/// world's global. Idempotent: if `Troll8` is already present nothing is
/// reinstalled (re-running an install must not duplicate or reset API state).
pub fn install_api<E: Engine + 'static>(
	engine: &Arc<E>,
	scope: &Scope<'_>,
	world: &World,
	page_window: Handle,
	extras: Vec<ExtraFn>,
) -> Result<()> {
	let global = world.global();
	if engine.get_prop(scope, global, API_OBJECT)?.is_some() {
		return Ok(());
	}
	let api = engine.make_object(scope)?;

	let engine2 = Arc::clone(engine);
	let get = move |scope: &Scope<'_>, args: &CallArgs| -> Result<Handle> {
		let object = need_arg(args, 0, "getHiddenProperty")?;
		let key = arg_string(&*engine2, scope, args, 1, "getHiddenProperty")?;
		let found = engine2.get_hidden(scope, object, &key)?;
		undefined_or(&*engine2, scope, found)
	};
	engine.set_prop(scope, api, "getHiddenProperty", engine.create_function(scope, Box::new(get))?)?;

	let engine2 = Arc::clone(engine);
	let set = move |scope: &Scope<'_>, args: &CallArgs| -> Result<Handle> {
		let object = need_arg(args, 0, "setHiddenProperty")?;
		let key = arg_string(&*engine2, scope, args, 1, "setHiddenProperty")?;
		let value = need_arg(args, 2, "setHiddenProperty")?;
		let previous = engine2.set_hidden(scope, object, &key, value)?;
		undefined_or(&*engine2, scope, previous)
	};
	engine.set_prop(scope, api, "setHiddenProperty", engine.create_function(scope, Box::new(set))?)?;

	let engine2 = Arc::clone(engine);
	let all = move |scope: &Scope<'_>, args: &CallArgs| -> Result<Handle> {
		let object = need_arg(args, 0, "getHiddenProperties")?;
		let entries = engine2.hidden_properties(scope, object)?;
		let out = engine2.make_object(scope)?;
		for (key, value) in &entries {
			engine2.set_prop(scope, out, key, *value)?;
		}
		Ok(out)
	};
	engine.set_prop(scope, api, "getHiddenProperties", engine.create_function(scope, Box::new(all))?)?;

	let engine2 = Arc::clone(engine);
	let caller = move |scope: &Scope<'_>, args: &CallArgs| -> Result<Handle> {
		let function = need_arg(args, 0, "getCaller")?;
		engine2.caller_of(scope, function)
	};
	engine.set_prop(scope, api, "getCaller", engine.create_function(scope, Box::new(caller))?)?;

	for extra in extras {
		let function = engine.create_function(scope, extra.callback)?;
		engine.set_prop(scope, api, extra.name, function)?;
	}

	engine.set_prop(scope, global, API_OBJECT, api)?;
	engine.set_prop(scope, global, UNSAFE_WINDOW, page_window)?;
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::mock::MockEngine;

	#[test]
	fn installs_api_object_and_unsafe_window_once() {
		let engine = Arc::new(MockEngine::new());
		let scope = engine.enter().unwrap();
		let world = engine.create_world(&scope).unwrap();
		let page_window = engine.make_object(&scope).unwrap();

		install_api(&engine, &scope, &world, page_window, Vec::new()).unwrap();
		let first = engine.created_functions();
		// Four built-ins, no extras.
		assert_eq!(first, vec!["getHiddenProperty", "setHiddenProperty", "getHiddenProperties", "getCaller"]);

		// Second install is a no-op (idempotent): no new natives.
		install_api(&engine, &scope, &world, page_window, Vec::new()).unwrap();
		assert_eq!(engine.created_functions(), first);

		// unsafeWindow exposes exactly the page window handle.
		let api_id = engine.value_id_set_on(world.global(), API_OBJECT).expect("Troll8 installed");
		let api = engine.handle_from_id(&scope, api_id);
		let sets = engine.sets_on(api);
		assert_eq!(sets.len(), 4);
		let exposed = engine.value_id_set_on(world.global(), UNSAFE_WINDOW).expect("unsafeWindow installed");
		assert_eq!(exposed, engine.handle_id(page_window));
	}

	#[test]
	fn callbacks_decode_args_and_encode_results() {
		let engine = Arc::new(MockEngine::new());
		let scope = engine.enter().unwrap();
		let world = engine.create_world(&scope).unwrap();
		let page_window = engine.make_object(&scope).unwrap();
		install_api(&engine, &scope, &world, page_window, Vec::new()).unwrap();

		// getHiddenProperty(obj, "key") reads through and returns the value.
		let obj = engine.make_object(&scope).unwrap();
		let key = engine.make_string(&scope, "key").unwrap();
		let stored = engine.make_string(&scope, "stored").unwrap();
		engine.set_hidden_value(obj, "key", stored);
		let got = engine.call_function(&scope, "getHiddenProperty", &[obj, key]).unwrap();
		assert_eq!(engine.handle_id(got), engine.handle_id(stored));

		// Missing keys surface as undefined, not errors.
		let key2 = engine.make_string(&scope, "absent").unwrap();
		let got = engine.call_function(&scope, "getHiddenProperty", &[obj, key2]).unwrap();
		assert!(engine.is_undefined(got));

		// setHiddenProperty returns the previous value.
		let key3 = engine.make_string(&scope, "key").unwrap();
		let next = engine.make_string(&scope, "next").unwrap();
		let prev = engine.call_function(&scope, "setHiddenProperty", &[obj, key3, next]).unwrap();
		assert_eq!(engine.handle_id(prev), engine.handle_id(stored));

		// Too few arguments is a script-visible TypeError via the backend.
		let err = engine.call_function(&scope, "getHiddenProperty", &[obj]).unwrap_err();
		assert!(matches!(err, EngineError::Internal(_)), "{err:?}");
	}
}
