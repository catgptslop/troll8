//! Mock [`Engine`] for the orchestration tests.
//!
//! Records calls and serves scripted answers. Fake handles are small integers
//! cast to pointers — never dereferenced by the mock — except the null
//! handle, which stands in for `undefined`.
//!
//! Test-only behaviours (documented where they bite):
//! - `make_string` registers its text so `coerce_string` round-trips.
//! - `eval_in` fails any source containing `THROW` (scripted throw).
//! - Callbacks are looked up by the name they were installed under; invoking
//!   one drops the registry lock first, because callbacks call back into the
//!   mock (a held `std::Mutex` guard across the call would deadlock).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use troll8_core::{CallArgs, Capabilities, Engine, EngineError, Handle, Result, Scope, World};

use crate::api::Callback;

const FIRST_ID: usize = 0x1000;

unsafe fn noop_leave(_: *mut ()) {}

/// Look up an installed native by name and invoke it with `args`.
fn invoke(
	callbacks: &Mutex<HashMap<usize, std::sync::Arc<Callback>>>,
	log: &Mutex<Vec<(usize, String, usize)>>,
	scope: &Scope<'_>,
	name: &str,
	args: &[Handle],
) -> Result<Handle> {
	let id = log
		.lock()
		.expect("mock log")
		.iter()
		.rev()
		.find(|(_, key, _)| key == name)
		.map(|(_, _, value)| *value)
		.expect("no such installed function");
	let callback = callbacks.lock().expect("mock callbacks").get(&id).map(std::sync::Arc::clone).expect("callback gone");
	let argv: Vec<*mut ()> = args.iter().map(Handle::as_ptr).collect();
	// SAFETY: fake handles are only stored, never dereferenced, by either
	// side of this call.
	let this = unsafe { Handle::new(scope, std::ptr::null_mut()) };
	let call = unsafe { CallArgs::new(scope, argv.as_ptr(), argv.len(), this) };
	callback(scope, &call)
}

pub(crate) struct MockEngine {
	next: AtomicUsize,
	strings: Mutex<HashMap<usize, String>>,
	hidden: Mutex<HashMap<(usize, String), usize>>,
	props: Mutex<HashMap<(usize, String), usize>>,
	sets_log: Mutex<Vec<(usize, String, usize)>>,
	callbacks: Mutex<HashMap<usize, std::sync::Arc<Callback>>>,
	created_order: Mutex<Vec<usize>>,
	evals: Mutex<Vec<String>>,
	worlds: Mutex<Vec<usize>>,
	pub(crate) fail_create_world: AtomicBool,
}

impl MockEngine {
	pub(crate) fn new() -> Self {
		MockEngine {
			next: AtomicUsize::new(FIRST_ID),
			strings: Mutex::new(HashMap::new()),
			hidden: Mutex::new(HashMap::new()),
			props: Mutex::new(HashMap::new()),
			sets_log: Mutex::new(Vec::new()),
			callbacks: Mutex::new(HashMap::new()),
			created_order: Mutex::new(Vec::new()),
			evals: Mutex::new(Vec::new()),
			worlds: Mutex::new(Vec::new()),
			fail_create_world: AtomicBool::new(false),
		}
	}

	fn fresh(&self) -> usize {
		self.next.fetch_add(8, Ordering::SeqCst)
	}

	fn rebuild(&self, scope: &Scope<'_>, id: usize) -> Handle {
		// SAFETY: fake ids are never dereferenced by the mock or its tests.
		unsafe { Handle::new(scope, id as *mut ()) }
	}

	pub(crate) fn handle_id(&self, handle: Handle) -> usize {
		handle.as_ptr() as usize
	}

	pub(crate) fn handle_from_id(&self, scope: &Scope<'_>, id: usize) -> Handle {
		self.rebuild(scope, id)
	}

	pub(crate) fn is_undefined(&self, handle: Handle) -> bool {
		handle.is_null()
	}

	/// Names the mock's natives were installed under, in creation order.
	pub(crate) fn created_functions(&self) -> Vec<String> {
		let order = self.created_order.lock().expect("mock order").clone();
		let log = self.sets_log.lock().expect("mock log").clone();
		order
			.iter()
			.filter_map(|id| log.iter().rev().find(|(_, _, value)| value == id).map(|(_, key, _)| key.clone()))
			.collect()
	}

	/// Value id last set under `key` on `object`, if any.
	pub(crate) fn value_id_set_on(&self, object: Handle, key: &str) -> Option<usize> {
		self.props.lock().expect("mock props").get(&(self.handle_id(object), key.to_string())).copied()
	}

	/// Every `(key, value id)` pair ever set on `object`, in order.
	pub(crate) fn sets_on(&self, object: Handle) -> Vec<(String, usize)> {
		let id = self.handle_id(object);
		self.sets_log.lock().expect("mock log").iter().filter(|(obj, _, _)| *obj == id).map(|(_, k, v)| (k.clone(), *v)).collect()
	}

	pub(crate) fn set_hidden_value(&self, object: Handle, key: &str, value: Handle) {
		self.hidden.lock().expect("mock hidden").insert((self.handle_id(object), key.to_string()), self.handle_id(value));
	}

	pub(crate) fn eval_sources(&self) -> Vec<String> {
		self.evals.lock().expect("mock evals").clone()
	}

	pub(crate) fn worlds_created(&self) -> usize {
		self.worlds.lock().expect("mock worlds").len()
	}

	/// Fake id of the most recent world global; rebuild a handle with
	/// [`MockEngine::handle_from_id`] (tests hold a scope for that).
	pub(crate) fn last_world_global_id(&self) -> Option<usize> {
		self.worlds.lock().expect("mock worlds").last().copied()
	}

	pub(crate) fn call_function(&self, scope: &Scope<'_>, name: &str, args: &[Handle]) -> Result<Handle> {
		invoke(&self.callbacks, &self.sets_log, scope, name, args)
	}
}

impl Engine for MockEngine {
	fn name(&self) -> &'static str {
		"mock"
	}

	fn version(&self) -> String {
		"0".to_string()
	}

	fn capabilities(&self) -> Capabilities {
		Capabilities {
			hidden_properties: true,
			hidden_property_enumeration: true,
			caller: true,
			heap_iteration: false,
			eval: true,
			function_creation: true,
			internals_access: false,
		}
	}

	fn enter(&self) -> Result<Scope<'_>> {
		// SAFETY: null raw with a noop leave; the mock never touches scope contents.
		Ok(unsafe { Scope::from_raw(std::ptr::null_mut(), noop_leave) })
	}

	fn get_hidden(&self, scope: &Scope<'_>, object: Handle, key: &str) -> Result<Option<Handle>> {
		Ok(self
			.hidden
			.lock()
			.expect("mock hidden")
			.get(&(self.handle_id(object), key.to_string()))
			.map(|id| self.rebuild(scope, *id)))
	}

	fn set_hidden(&self, scope: &Scope<'_>, object: Handle, key: &str, value: Handle) -> Result<Option<Handle>> {
		Ok(self
			.hidden
			.lock()
			.expect("mock hidden")
			.insert((self.handle_id(object), key.to_string()), self.handle_id(value))
			.map(|id| self.rebuild(scope, id)))
	}

	fn delete_hidden(&self, _scope: &Scope<'_>, _object: Handle, _key: &str) -> Result<bool> {
		unimplemented!("mock: delete_hidden")
	}

	fn hidden_properties(&self, scope: &Scope<'_>, object: Handle) -> Result<std::collections::BTreeMap<String, Handle>> {
		let id = self.handle_id(object);
		Ok(self
			.hidden
			.lock()
			.expect("mock hidden")
			.iter()
			.filter(|((obj, _), _)| *obj == id)
			.map(|((_, key), value)| (key.clone(), self.rebuild(scope, *value)))
			.collect())
	}

	fn own_keys(&self, _scope: &Scope<'_>, _object: Handle) -> Result<Vec<String>> {
		unimplemented!("mock: own_keys")
	}

	fn own_keys_all(&self, _scope: &Scope<'_>, _object: Handle) -> Result<Vec<String>> {
		unimplemented!("mock: own_keys_all")
	}

	fn prototype_chain(&self, _scope: &Scope<'_>, _object: Handle) -> Result<Vec<Handle>> {
		unimplemented!("mock: prototype_chain")
	}

	fn get_own(&self, _scope: &Scope<'_>, _object: Handle, _key: &str) -> Result<Option<Handle>> {
		unimplemented!("mock: get_own")
	}

	fn class_name(&self, _scope: &Scope<'_>, _object: Handle) -> Result<String> {
		unimplemented!("mock: class_name")
	}

	fn call(&self, _scope: &Scope<'_>, _this: Handle, _function: Handle, _args: &[Handle]) -> Result<Handle> {
		unimplemented!("mock: call")
	}

	fn construct(&self, _scope: &Scope<'_>, _function: Handle, _args: &[Handle]) -> Result<Handle> {
		unimplemented!("mock: construct")
	}

	fn caller_of(&self, _scope: &Scope<'_>, _function: Handle) -> Result<Handle> {
		Err(EngineError::Unsupported { what: "caller_of", reason: "mock has no frames".to_string() })
	}

	fn create_function(&self, scope: &Scope<'_>, callback: Box<Callback>) -> Result<Handle> {
		let id = self.fresh();
		self.callbacks.lock().expect("mock callbacks").insert(id, callback.into());
		self.created_order.lock().expect("mock order").push(id);
		Ok(self.rebuild(scope, id))
	}

	fn eval(&self, _scope: &Scope<'_>, _source: &str) -> Result<Handle> {
		unimplemented!("mock: eval")
	}

	fn visit_heap(&self, _scope: &Scope<'_>, _visit: &mut dyn FnMut(Handle)) -> Result<usize> {
		unimplemented!("mock: visit_heap")
	}

	fn collect_garbage(&self, _scope: &Scope<'_>) -> Result<()> {
		unimplemented!("mock: collect_garbage")
	}

	fn make_undefined(&self, scope: &Scope<'_>) -> Result<Handle> {
		// SAFETY: null is the documented empty handle; never dereferenced.
		Ok(unsafe { Handle::new(scope, std::ptr::null_mut()) })
	}

	fn make_string(&self, scope: &Scope<'_>, value: &str) -> Result<Handle> {
		let id = self.fresh();
		self.strings.lock().expect("mock strings").insert(id, value.to_string());
		Ok(self.rebuild(scope, id))
	}

	fn coerce_string(&self, _scope: &Scope<'_>, value: Handle) -> Result<String> {
		self.strings
			.lock()
			.expect("mock strings")
			.get(&self.handle_id(value))
			.cloned()
			.ok_or_else(|| EngineError::Internal("mock: no string for handle".to_string()))
	}

	fn make_object(&self, scope: &Scope<'_>) -> Result<Handle> {
		Ok(self.rebuild(scope, self.fresh()))
	}

	fn set_prop(&self, _scope: &Scope<'_>, object: Handle, key: &str, value: Handle) -> Result<()> {
		let (obj, val) = (self.handle_id(object), self.handle_id(value));
		self.props.lock().expect("mock props").insert((obj, key.to_string()), val);
		self.sets_log.lock().expect("mock log").push((obj, key.to_string(), val));
		Ok(())
	}

	fn get_prop(&self, scope: &Scope<'_>, object: Handle, key: &str) -> Result<Option<Handle>> {
		Ok(self
			.props
			.lock()
			.expect("mock props")
			.get(&(self.handle_id(object), key.to_string()))
			.map(|id| self.rebuild(scope, *id)))
	}

	fn create_world(&self, scope: &Scope<'_>) -> Result<World> {
		if self.fail_create_world.load(Ordering::SeqCst) {
			return Err(EngineError::Internal("mock: no world".to_string()));
		}
		let world = World::from_global(self.rebuild(scope, self.fresh()));
		self.worlds.lock().expect("mock worlds").push(self.handle_id(world.global()));
		Ok(world)
	}

	fn eval_in(&self, scope: &Scope<'_>, _world: &World, source: &str) -> Result<Handle> {
		self.evals.lock().expect("mock evals").push(source.to_string());
		if source.contains("THROW") {
			return Err(EngineError::Thrown { message: "mock: scripted throw".to_string() });
		}
		Ok(self.rebuild(scope, self.fresh()))
	}
}
