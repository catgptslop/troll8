//! egui injector GUI for troll8.
//!
//! Pick a target process, point at the built `troll8` library (or drop one
//! onto the window), and inject via [`injeqt`]. The capabilities panel below
//! mirrors [`troll8_core::api`] so you can see what the injected library
//! will be able to do once loaded.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use injeqt::{Library, inject};
use troll8_core::api::Support;
use troll8_script::{Script, load_dir};

mod target;
use target::{module_file_name, module_present, remote_modules, remote_pe_magic};

/// One row of the capabilities panel: JS-facing name plus support level.
fn capability_rows() -> Vec<(&'static str, Support)> {
	vec![
		("getHiddenProperty", troll8_core::api::GET_HIDDEN_PROPERTY),
		("setHiddenProperty", troll8_core::api::SET_HIDDEN_PROPERTY),
		("getHiddenProperties", troll8_core::api::GET_HIDDEN_PROPERTIES),
		("getCaller", troll8_core::api::GET_CALLER),
		("getBoundThis", troll8_core::api::GET_BOUND_THIS),
		("findInstances (getgc-style)", troll8_core::api::FIND_INSTANCES),
		("iterateHeap", troll8_core::api::ITERATE_HEAP),
	]
}

fn support_label(support: Support) -> (&'static str, egui::Color32) {
	match support {
		Support::Direct => ("direct", egui::Color32::GREEN),
		Support::NeedsInternal => ("needs internal", egui::Color32::YELLOW),
		Support::Unavailable => ("unavailable", egui::Color32::GRAY),
	}
}

/// Default table path: next to the executable (same dir convention as the
/// library default), overridable in the UI.
fn default_table_path() -> PathBuf {
	std::env::current_exe()
		.ok()
		.and_then(|exe| exe.parent().map(|dir| dir.join("table.json")))
		.unwrap_or_else(|| PathBuf::from("table.json"))
}

/// Hook address for isolate capture: the table's `NewFromUtf8` RVA rebased
/// onto the module's load address in the target. `None` when the table
/// lacks a plain RVA entry for it.
fn hook_address_from_table(table: &troll8_resolve::table::SymbolTable, chrome_base: usize) -> Option<usize> {
	match table.get("v8::String::NewFromUtf8") {
		Ok(troll8_resolve::table::Entry::Rva { rva, .. }) => Some(chrome_base + *rva as usize),
		_ => None,
	}
}

/// Default scripts dir: `<workspace>/scripts` next to the target dir holding
/// this executable (dev layout), else a relative `scripts` fallback.
fn default_scripts_dir() -> PathBuf {
	std::env::current_exe()
		.ok()
		.and_then(|exe| exe.parent()?.parent().map(|ws| ws.join("scripts")))
		.unwrap_or_else(|| PathBuf::from("scripts"))
}

/// Hex address parser for the watch field (`0x…` prefix optional).
fn parse_hex_u64(text: &str) -> Option<u64> {
	let digits = text.trim().strip_prefix("0x").or_else(|| text.trim().strip_prefix("0X")).unwrap_or_else(|| text.trim());
	if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
		return None;
	}
	u64::from_str_radix(digits, 16).ok()
}

/// One-line summary of a script's gating for the list UI.
fn describe_script(script: &Script) -> String {
	let run_at = match script.meta.run_at {
		troll8_script::RunAt::Start => "document-start",
		troll8_script::RunAt::End => "document-end",
		troll8_script::RunAt::Idle => "document-idle",
	};
	if script.meta.matches.is_empty() {
		format!("{run_at} · matches all URLs")
	} else {
		format!("{run_at} · {}", script.meta.matches.join(", "))
	}
}

/// File name of the troll8 library for this OS.
fn default_library_file_name() -> &'static str {
	if cfg!(windows) {
		"troll8.dll"
	} else if cfg!(target_os = "macos") {
		"libtroll8.dylib"
	} else {
		"libtroll8.so"
	}
}

/// Default library path: next to this executable (same `target/{debug,release}`
/// dir the `troll8` cdylib lands in when built from this workspace).
fn default_library_path() -> PathBuf {
	std::env::current_exe()
		.ok()
		.and_then(|exe| exe.parent().map(|dir| dir.join(default_library_file_name())))
		.unwrap_or_else(|| PathBuf::from(default_library_file_name()))
}

fn is_library_file(path: &Path) -> bool {
	path.extension().is_some_and(|ext| {
		let ext = ext.to_string_lossy().to_ascii_lowercase();
		ext == "dll" || ext == "so" || ext == "dylib"
	})
}

#[derive(Debug, Clone)]
struct ProcEntry {
	pid: u32,
	name: String,
	/// Chromium `--type=` value (`renderer`, `gpu-process`, …). Empty when
	/// the process has no such flag — notably the main browser process.
	role: String,
	/// Joined command line, shown on hover.
	cmdline: String,
	memory_mb: u64,
}

/// Chromium child-process role from its command line (`--type=renderer`).
/// The main browser process carries no `--type` flag, which is itself the
/// tell: an empty role on a chrome.exe means "the browser process".
fn parse_role(cmd: &[String]) -> &str {
	cmd.iter().find_map(|arg| arg.strip_prefix("--type=")).unwrap_or("")
}

fn refresh_processes() -> Vec<ProcEntry> {
	let system = sysinfo::System::new_all();
	let mut out: Vec<ProcEntry> = system
		.processes()
		.iter()
		.map(|(pid, proc)| {
			let cmd: Vec<String> =
				proc.cmd().iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
			ProcEntry {
				pid: pid.as_u32(),
				name: proc.name().to_string_lossy().into_owned(),
				role: parse_role(&cmd).to_string(),
				cmdline: cmd.join(" "),
				memory_mb: proc.memory() / 1024 / 1024,
			}
		})
		.collect();
	out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.pid.cmp(&b.pid)));
	out
}

#[derive(Debug, Clone)]
enum Status {
	Idle,
	Ok(String),
	Err(String),
}

struct Gui {
	pid_text: String,
	selected_name: String,
	lib_path: String,
	filter: String,
	renderers_only: bool,
	/// Manual mapping bypasses the target's loader: required for sandboxed
	/// targets (Chrome renderers), where LoadLibrary cannot succeed.
	method_manual: bool,
	processes: Vec<ProcEntry>,
	target_modules: Option<Result<Vec<target::RemoteModule>, String>>,
	/// Last manual mapping: (pid, remote base). Powers the console ping.
	mapped: Option<(u32, usize)>,
	/// V8 function address (hex) under isolate watch. Empty until a PDB or
	/// symbols provide one — the capture flow parks here meanwhile.
	watch_address: String,
	/// Symbol-table path for resolving the hook address (xtask-pdb output).
	table_path: String,
	/// VEH registration handle inside the target (from `troll8_add_veh`).
	veh_handle: Option<u64>,
	/// Last observed isolate value (0/None = not yet captured).
	isolate: Option<u64>,
	scripts_dir: String,
	scripts: Vec<Script>,
	scripts_error: Option<String>,
	enabled: HashMap<String, bool>,
	status: Status,
	log: Vec<String>,
}

impl Gui {
	fn new() -> Self {
		let mut gui = Gui {
			pid_text: String::new(),
			selected_name: String::new(),
			lib_path: default_library_path().to_string_lossy().into_owned(),
			filter: String::from("chrome"),
			renderers_only: false,
			method_manual: true,
			processes: refresh_processes(),
			target_modules: None,
			mapped: None,
			watch_address: String::new(),
			table_path: default_table_path().to_string_lossy().into_owned(),
			veh_handle: None,
			isolate: None,
			scripts_dir: default_scripts_dir().to_string_lossy().into_owned(),
			scripts: Vec::new(),
			scripts_error: None,
			enabled: HashMap::new(),
			status: Status::Idle,
			log: Vec::new(),
		};
		gui.refresh_scripts();
		gui
	}

	/// Reload scripts from the dir field; records failures instead of dying
	/// (a missing dir on first launch is normal, not fatal).
	fn refresh_scripts(&mut self) {
		match load_dir(Path::new(&self.scripts_dir)) {
			Ok(scripts) => {
				for script in &scripts {
					self.enabled.entry(script.name.clone()).or_insert(true);
				}
				let names: Vec<String> = scripts.iter().map(|s| s.name.clone()).collect();
				self.enabled.retain(|name, _| names.contains(name));
				self.scripts = scripts;
				self.scripts_error = None;
			}
			Err(e) => {
				self.scripts_error = Some(format!("could not load scripts: {e}"));
			}
		}
	}

	fn push_log(&mut self, line: String) {
		if self.log.len() >= 50 {
			self.log.remove(0);
		}
		self.log.push(line);
	}

	fn do_inject(&mut self) {
		let pid: u32 = match self.pid_text.trim().parse() {
			Ok(pid) => pid,
			Err(_) => {
				let msg = format!("not a process id: {:?}", self.pid_text.trim());
				self.push_log(format!("inject: {msg}"));
				self.status = Status::Err(msg);
				return;
			}
		};
		let path = PathBuf::from(self.lib_path.trim());
		if !path.is_file() {
			let msg = format!("library not found: {}", path.display());
			self.push_log(format!("inject: {msg}"));
			self.status = Status::Err(msg);
			return;
		}
		// Sandboxed targets may be unable to open the original file at all
		// (tight DACL, no usable grant for a restricted token). Manual
		// mapping reads the file locally and needs no staging.
		let load_path = if self.method_manual {
			path.clone()
		} else {
			match target::stage_library_for_sandbox(&path) {
				Ok(staged) => {
					self.push_log(format!("staging: {}", staged.display()));
					staged
				}
				Err(e) => {
					self.push_log(format!("staging failed ({e}) — loading from original path"));
					path.clone()
				}
			}
		};
		let target = if self.selected_name.is_empty() {
			format!("pid {pid}")
		} else {
			format!("{} (pid {pid})", self.selected_name)
		};
		if self.method_manual {
			// Manual mapping reads the file locally (no staging needed) and
			// creates no loader entry, so presence is verified by reading
			// the MZ magic at the returned base instead of the module list.
			match injeqt::manual_map(pid, Library(load_path.clone())) {
				Ok(base) => match remote_pe_magic(pid, base) {
					Ok(true) => {
						let msg = format!(
							"mapped {} into {target} @ 0x{base:X} — verified (no loader entry by design)",
							load_path.display()
						);
						self.push_log(format!("inject: {msg}"));
						self.status = Status::Ok(msg);
						self.mapped = Some((pid, base));
					}
					Ok(false) => {
						let msg = format!("WARNING: manual map returned 0x{base:X} but no MZ there — mapping failed");
						self.push_log(format!("inject: {msg}"));
						self.status = Status::Err(msg);
					}
					Err(e) => {
						let msg = format!("mapped into {target} @ 0x{base:X} (unverified: {e})");
						self.push_log(format!("inject: {msg}"));
						self.status = Status::Ok(msg);
					}
				},
				Err(e) => {
					let msg = format!("manual map into {target} failed: {e:?}");
					self.push_log(format!("inject: {msg}"));
					self.status = Status::Err(msg);
				}
			}
			return;
		}
		match inject(pid, Library(load_path.clone())) {
			Ok(()) => {
				// The call succeeding only means the remote thread ran.
				// Confirm the module actually landed in the target.
				let want = module_file_name(&load_path.to_string_lossy()).to_string();
				match remote_modules(pid) {
					Ok(mods) => {
						let present = module_present(&mods, &want);
						let count = mods.len();
						self.target_modules = Some(Ok(mods));
						if present {
							let msg = format!(
								"injected {} into {target} — verified present ({count} modules)",
								load_path.display()
							);
							self.push_log(format!("inject: {msg}"));
							self.status = Status::Ok(msg);
						} else {
							let msg = format!(
								"WARNING: inject call succeeded but {want} is not in {target} ({count} modules) — remote LoadLibrary failed"
							);
							self.push_log(format!("inject: {msg}"));
							self.status = Status::Err(msg);
						}
					}
					Err(e) => {
						let msg = format!("injected {} into {target} (loaded, but unverified: {e})", load_path.display());
						self.push_log(format!("inject: {msg}"));
						self.status = Status::Ok(msg);
					}
				}
			}
			Err(e) => {
				let msg = format!("inject into {target} failed: {e:?}");
				self.push_log(format!("inject: {msg}"));
				self.status = Status::Err(msg);
			}
		}
	}

	/// Remote address of a DLL export: local file bytes carry the same RVAs
	/// as the mapped image, so `base + export_rva` is where the export lives
	/// in the target. Needs a manual mapping for `base`.
	fn resolve_remote_export(&self, export: &str) -> Result<(u32, usize), String> {
		let (pid, base) = self.mapped.ok_or_else(|| "manual-map a module first".to_string())?;
		let bytes =
			std::fs::read(self.lib_path.trim()).map_err(|e| format!("cannot re-read library: {e}"))?;
		let image = troll8_resolve::pe::Image::parse(&bytes, troll8_resolve::pe::ImageKind::File)
			.map_err(|e| e.to_string())?;
		let rva = image
			.export_rva(export)
			.ok_or_else(|| format!("library has no {export} export (rebuild the DLL?)"))?;
		Ok((pid, base + rva as usize))
	}

	/// Start a remote thread at the mapped module's `troll8_ping` export.
	/// Exit 1 proves code inside the module executes on demand — the first
	/// rung above "bytes are mapped". Needs no isolate, table, or arguments.
	fn do_ping(&mut self) {
		match self.resolve_remote_export("troll8_ping") {
			Ok((pid, address)) => match injeqt::remote_call(pid, address, [0, 0, 0, 0]) {
				Ok(1) => {
					let msg = format!("ping @ 0x{address:X}: module alive (exit 1)");
					self.push_log(format!("ping: {msg}"));
					self.status = Status::Ok(msg);
				}
				Ok(code) => {
					let msg = format!("ping @ 0x{address:X} returned {code:#X} — unexpected, see log");
					self.push_log(format!("ping: {msg}"));
					self.status = Status::Err(msg);
				}
				Err(e) => {
					let msg = format!("ping failed: {e:?}");
					self.push_log(format!("ping: {msg}"));
					self.status = Status::Err(msg);
				}
			},
			Err(e) => {
				let msg = format!("ping: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
			}
		}
	}

	/// Load a table.json (xtask-pdb output) and fill the watch field with the
	/// hook address: the table's `NewFromUtf8` RVA rebased onto the module's
	/// load address in the target process.
	fn do_load_table(&mut self) {
		let text = match std::fs::read_to_string(self.table_path.trim()) {
			Ok(text) => text,
			Err(e) => {
				let msg = format!("table: cannot read file: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		let table = match troll8_resolve::table::SymbolTable::from_json(&text) {
			Ok(table) => table,
			Err(e) => {
				let msg = format!("table: cannot parse: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		let pid: u32 = match self.pid_text.trim().parse() {
			Ok(pid) => pid,
			Err(_) => {
				let msg = "table: need a numeric PID to locate the module".to_string();
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		let mods = match remote_modules(pid) {
			Ok(mods) => mods,
			Err(e) => {
				let msg = format!("table: cannot list target modules: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		let base = mods
			.iter()
			.find(|m| module_file_name(&m.name).eq_ignore_ascii_case(&table.module.name))
			.map(|m| m.base);
		let Some(base) = base else {
			let msg = format!("table: {} not loaded in pid {pid}", table.module.name);
			self.push_log(msg.clone());
			self.status = Status::Err(msg);
			return;
		};
		match hook_address_from_table(&table, base) {
			Some(address) => {
				self.watch_address = format!("0x{address:X}");
				let msg = format!("table: hook = NewFromUtf8 @ 0x{address:X} (watch field filled)");
				self.push_log(msg.clone());
				self.status = Status::Ok(msg);
			}
			None => {
				let msg = "table: no plain NewFromUtf8 RVA entry — re-extract with that key".to_string();
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
			}
		}
	}

	/// Full watch setup: register the target's VEH, point it at `address`,
	/// and arm the watchpoint on the target's own threads from inside (a
	/// remote thread running the new `troll8_arm_watch` export). Arming runs
	/// in-target because sandboxed processes deny thread manipulation to
	/// outside handles while same-token access succeeds. Afterwards, use the
	/// page normally — the first call of the watched V8 function (which
	/// receives the isolate as its first argument) captures it.
	fn do_watch(&mut self) {
		let address = match parse_hex_u64(&self.watch_address) {
			Some(address) if address != 0 => address,
			_ => {
				let msg = "watch: enter a nonzero V8 function address in hex".to_string();
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		let (pid, add_veh) = match self.resolve_remote_export("troll8_add_veh") {
			Ok(pair) => pair,
			Err(e) => {
				let msg = format!("watch: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		let handle = match injeqt::remote_call(pid, add_veh, [0, 0, 0, 0]) {
			Ok(handle) if handle != 0 => handle as u64,
			Ok(_) => {
				let msg = "watch: VEH registration returned null".to_string();
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
			Err(e) => {
				let msg = format!("watch: VEH registration failed: {e:?}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		let (_, watch) = match self.resolve_remote_export("troll8_watch_isolate") {
			Ok(pair) => pair,
			Err(e) => {
				let msg = format!("watch: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		if let Err(e) = injeqt::remote_call(pid, watch, [address, 0, 0, 0]) {
			let msg = format!("watch: setting watch address failed: {e:?}");
			self.push_log(msg.clone());
			self.status = Status::Err(msg);
			return;
		}
		let (_, arm) = match self.resolve_remote_export("troll8_arm_watch") {
			Ok(pair) => pair,
			Err(e) => {
				let msg = format!("watch: {e} (rebuild the DLL for in-target arming)");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		match injeqt::remote_call(pid, arm, [address, 0, 0, 0]) {
			Ok(0) => {
				let msg = "watch: in-target arming programmed no threads — target too locked down even from inside".to_string();
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
			}
			Ok(count) => {
				self.veh_handle = Some(handle);
				let msg = format!("watching 0x{address:X} on {count} threads (armed in-target) — use the page, then Check isolate");
				self.push_log(format!("watch: {msg}"));
				self.status = Status::Ok(msg);
			}
			Err(e) => {
				let msg = format!("watch: arming threads failed: {e:?}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
			}
		}
	}
	fn do_check_isolate(&mut self) {
		let (pid, address) = match self.resolve_remote_export("troll8_isolate") {
			Ok(pair) => pair,
			Err(e) => {
				let msg = format!("isolate: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		match injeqt::remote_call(pid, address, [0, 0, 0, 0]) {
			Ok(isolate) if isolate != 0 => {
				self.isolate = Some(isolate as u64);
				let msg = format!("ISOLATE: 0x{isolate:X} — a V8 thread handed it over");
				self.push_log(format!("isolate: {msg}"));
				self.status = Status::Ok(msg);
			}
			Ok(_) => {
				let msg = "isolate: not yet — interact with the page (navigate, click, type) and check again".to_string();
				self.push_log(msg.clone());
				self.status = Status::Ok(msg);
			}
			Err(e) => {
				let msg = format!("isolate check failed: {e:?}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
			}
		}
	}

	/// Remove the VEH registration and clear thread breakpoints.
	fn do_disarm(&mut self) {
		let (pid, _) = match self.mapped {
			Some(pair) => pair,
			None => {
				let msg = "disarm: nothing mapped".to_string();
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
				return;
			}
		};
		if let Some(handle) = self.veh_handle.take() {
			match self.resolve_remote_export("troll8_remove_veh") {
				Ok((_, address)) => match injeqt::remote_call(pid, address, [handle, 0, 0, 0]) {
					Ok(_) => self.push_log("disarm: VEH removed".to_string()),
					Err(e) => self.push_log(format!("disarm: VEH removal failed: {e:?}")),
				},
				Err(e) => self.push_log(format!("disarm: {e}")),
			}
		}
		match self.resolve_remote_export("troll8_disarm_watch") {
			Ok((_, address)) => match injeqt::remote_call(pid, address, [0, 0, 0, 0]) {
				Ok(count) => {
					let msg = format!("disarmed ({count} threads cleared in-target)");
					self.push_log(format!("disarm: {msg}"));
					self.status = Status::Ok(msg);
				}
				Err(e) => {
					let msg = format!("disarm failed: {e:?}");
					self.push_log(format!("disarm: {msg}"));
					self.status = Status::Err(msg);
				}
			},
			Err(e) => {
				let msg = format!("disarm: {e}");
				self.push_log(msg.clone());
				self.status = Status::Err(msg);
			}
		}
	}

	/// Accept a library dropped onto the window.
	fn handle_dropped_files(&mut self, ctx: &egui::Context) {
		let dropped: Vec<PathBuf> =
			ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
		if let Some(path) = dropped.into_iter().find(|p| is_library_file(p)) {
			self.lib_path = path.to_string_lossy().into_owned();
			self.push_log(format!("library: {}", self.lib_path));
		}
	}
}

impl eframe::App for Gui {
	fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
		self.handle_dropped_files(ctx);

		egui::CentralPanel::default().show(ctx, |ui| {
			ui.heading("troll8 injector");
			ui.label("Pick a process, point at the troll8 library, inject.");
			ui.separator();

			ui.collapsing("Target process", |ui| {
				ui.horizontal(|ui| {
					ui.label("Filter:");
					let _ = ui.text_edit_singleline(&mut self.filter);
					if ui.button("Refresh").clicked() {
						self.processes = refresh_processes();
					}
				});
				ui.checkbox(&mut self.renderers_only, "Renderers only (page JS lives here)");
				ui.weak("Which renderer hosts your tab? In Chrome: Shift+Esc, match the tab's Process ID.");
				let needle = self.filter.to_lowercase();
				let matched = self
					.processes
					.iter()
					.filter(|p| needle.is_empty() || p.name.to_lowercase().contains(&needle))
					.filter(|p| !self.renderers_only || p.role == "renderer")
					.count();
				let shown: Vec<ProcEntry> = self
					.processes
					.iter()
					.filter(|p| needle.is_empty() || p.name.to_lowercase().contains(&needle))
					.filter(|p| !self.renderers_only || p.role == "renderer")
					.take(300)
					.cloned()
					.collect();
				egui::ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
					for proc in &shown {
						let selected = self.pid_text.trim() == proc.pid.to_string();
						let label = if proc.role.is_empty() {
							format!("{}  ({}) · {} MB · browser process", proc.name, proc.pid, proc.memory_mb)
						} else {
							format!("{}  ({}) · [{}] · {} MB", proc.name, proc.pid, proc.role, proc.memory_mb)
						};
						let mut response = ui.selectable_label(selected, label);
						if !proc.cmdline.is_empty() {
							response = response.on_hover_text(proc.cmdline.chars().take(600).collect::<String>());
						}
						if response.clicked() {
							self.pid_text = proc.pid.to_string();
							self.selected_name = if proc.role.is_empty() {
								format!("{} (browser)", proc.name)
							} else {
								format!("{} ({})", proc.name, proc.role)
							};
						}
					}
				});
				if matched > shown.len() {
					ui.weak(format!("…showing {} of {matched} (narrow the filter)", shown.len()));
				} else {
					ui.weak(format!("{matched} processes"));
				}
			});

			ui.horizontal(|ui| {
				ui.label("PID:");
				ui.text_edit_singleline(&mut self.pid_text);
				if !self.selected_name.is_empty() {
					ui.weak(&self.selected_name);
				}
			});

			ui.separator();
			ui.horizontal(|ui| {
				ui.label("Library:");
				ui.text_edit_singleline(&mut self.lib_path);
			});
			let lib_exists = Path::new(self.lib_path.trim()).is_file();
			if lib_exists {
				ui.colored_label(egui::Color32::GREEN, "library found — or drop a .dll/.so/.dylib onto this window");
			} else {
				ui.colored_label(egui::Color32::RED, "library path does not exist");
			}

			ui.separator();
			ui.horizontal(|ui| {
				ui.label("Method:");
				ui.radio_value(&mut self.method_manual, true, "Manual map");
				ui.radio_value(&mut self.method_manual, false, "LoadLibrary");
			});
			ui.weak("Manual map bypasses the target loader (needed for sandboxed targets). LoadLibrary is the classic path.");
			let pid_ok = self.pid_text.trim().parse::<u32>().is_ok();
			let can_inject = pid_ok && lib_exists;
			if ui.add_enabled(can_inject, egui::Button::new("Inject")).clicked() {
				self.do_inject();
			}
			if !pid_ok {
				ui.weak("enter a numeric PID (or pick a process above)");
			}
			match &self.status {
				Status::Idle => {}
				Status::Ok(msg) => {
					ui.colored_label(egui::Color32::GREEN, msg);
				}
				Status::Err(msg) => {
					ui.colored_label(egui::Color32::RED, msg);
				}
			}

			ui.separator();
			ui.horizontal(|ui| {
				ui.label("Target modules:");
				if ui.button("List target modules").clicked() {
					match self.pid_text.trim().parse::<u32>() {
						Ok(pid) => {
							self.target_modules = Some(remote_modules(pid));
							self.push_log(format!("modules: snapshot of pid {pid}"));
						}
						Err(_) => self.push_log("modules: need a numeric PID first".to_string()),
					}
				}
			});
			if let Some(result) = &self.target_modules {
				match result {
					Ok(mods) => {
						egui::CollapsingHeader::new(format!("{} modules in target", mods.len())).show(ui, |ui| {
							egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
								egui::Grid::new("mods").num_columns(2).spacing([12.0, 1.0]).show(ui, |ui| {
									for m in mods {
										ui.monospace(&m.name);
										ui.weak(format!("0x{:X}", m.base));
										ui.end_row();
									}
								});
							});
						});
					}
					Err(e) => {
						ui.colored_label(egui::Color32::RED, format!("could not list target modules: {e}"));
					}
				}
			}

			ui.separator();
			ui.horizontal(|ui| {
				ui.label("Module console:");
				let can_ping = self.mapped.is_some();
				if ui.add_enabled(can_ping, egui::Button::new("Ping")).clicked() {
					self.do_ping();
				}
			});
			match self.mapped {
				Some((pid, base)) => {
					ui.weak(format!(
						"mapped module @ 0x{base:X} in pid {pid} — ping starts a remote thread at its troll8_ping export"
					));
				}
				None => {
					ui.weak("Manual-map a module first — ping needs its remote base.");
				}
			}

			ui.separator();
			ui.horizontal(|ui| {
				ui.label("Symbol table:");
				ui.text_edit_singleline(&mut self.table_path);
				if ui.button("Load table").clicked() {
					self.do_load_table();
				}
			});
			ui.horizontal(|ui| {
				ui.label("V8 address (hex):");
				ui.text_edit_singleline(&mut self.watch_address).on_hover_text("V8 function address in hex (takes the isolate as its first argument)");
				if ui.button("Watch").clicked() {
					self.do_watch();
				}
				if ui.button("Check isolate").clicked() {
					self.do_check_isolate();
				}
				if ui.button("Disarm").clicked() {
					self.do_disarm();
				}
			});
			match self.isolate {
				Some(value) => {
					ui.colored_label(egui::Color32::GREEN, format!("isolate: 0x{value:X}"));
				}
				None => {
					ui.weak("no isolate yet — load a table (or paste an address), Watch, use the page, Check isolate");
				}
			}
			ui.weak("How it works: VEH in the module plus an in-target hardware breakpoint on all threads; the watched function's first call hands over its isolate.");

			ui.separator();
			ui.horizontal(|ui| {
				ui.label("Scripts:");
				ui.text_edit_singleline(&mut self.scripts_dir);
				if ui.button("Refresh").clicked() {
					self.refresh_scripts();
				}
			});
			if let Some(e) = &self.scripts_error {
				ui.colored_label(egui::Color32::RED, e.clone());
			}
			if self.scripts.is_empty() {
				ui.weak("no scripts — put .js files with troll8-script metadata in the dir above");
			} else {
				egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
					for i in 0..self.scripts.len() {
						let name = self.scripts[i].name.clone();
						let summary = describe_script(&self.scripts[i]);
						ui.horizontal(|ui| {
							let enabled = self.enabled.entry(name.clone()).or_insert(true);
							ui.checkbox(enabled, "");
							ui.label(&name);
							ui.weak(summary);
						});
					}
				});
			}
			ui.weak("Running scripts needs isolate entry (hook-based) — staged here for init; not yet executable.");

			ui.separator();
			egui::CollapsingHeader::new("troll8 capabilities").show(ui, |ui| {
				egui::Grid::new("caps").num_columns(2).spacing([12.0, 2.0]).show(ui, |ui| {
					for (name, support) in capability_rows() {
						ui.label(name);
						let (text, color) = support_label(support);
						ui.colored_label(color, text);
						ui.end_row();
					}
				});
			});

			if !self.log.is_empty() {
				ui.separator();
				egui::CollapsingHeader::new("Log").show(ui, |ui| {
					egui::ScrollArea::vertical().max_height(120.0).show(ui, |ui| {
						for line in &self.log {
							ui.monospace(line);
						}
					});
				});
			}
		});
	}
}

fn main() -> Result<(), eframe::Error> {
	let viewport = egui::ViewportBuilder::default().with_inner_size([560.0, 720.0]);
	let options = eframe::NativeOptions { viewport, ..Default::default() };
	eframe::run_native("troll8 injector", options, Box::new(|_cc| Ok(Box::new(Gui::new()))))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn default_library_name_matches_os() {
		let name = default_library_file_name();
		if cfg!(windows) {
			assert_eq!(name, "troll8.dll");
		} else if cfg!(target_os = "macos") {
			assert_eq!(name, "libtroll8.dylib");
		} else {
			assert_eq!(name, "libtroll8.so");
		}
		assert!(is_library_file(Path::new(name)));
		assert!(!is_library_file(Path::new("notes.txt")));
	}

	#[test]
	fn capabilities_panel_covers_the_api_surface() {
		let rows = capability_rows();
		assert_eq!(rows.len(), 7);
		assert!(rows.iter().any(|(name, s)| *name == "getBoundThis" && *s == Support::Direct));
	}

	#[test]
	fn scripts_dir_defaults_to_a_scripts_folder() {
		assert_eq!(default_scripts_dir().file_name().unwrap(), "scripts");
	}

	#[test]
	fn watch_address_parses_hex_with_optional_prefix() {
		assert_eq!(parse_hex_u64("0x14001234"), Some(0x14001234));
		assert_eq!(parse_hex_u64("14001234"), Some(0x14001234));
		assert_eq!(parse_hex_u64("  0Xff  "), Some(0xff));
		assert_eq!(parse_hex_u64(""), None);
		assert_eq!(parse_hex_u64("0x"), None);
		assert_eq!(parse_hex_u64("12zz"), None);
		assert_eq!(parse_hex_u64("0x10000000000000000"), None);
	}

	#[test]
	fn hook_address_rebases_table_rva_onto_module_base() {
		use troll8_resolve::table::{Entry, ModuleIdentity, Provenance, SymbolTable};
		let mut table = SymbolTable::new(ModuleIdentity {
			name: "chrome.dll".into(),
			machine: 0xAA64,
			size_of_image: 0x1000,
			time_date_stamp: 1,
			pdb: None,
		});
		table.set("v8::String::NewFromUtf8", Entry::Rva { rva: 0x4162AB0, size: 0, provenance: Provenance::Pdb });
		assert_eq!(hook_address_from_table(&table, 0x1_0000_0000), Some(0x1_0416_2AB0));
		table.set("v8::String::NewFromUtf8", Entry::Unsupported { reason: "gone".into() });
		assert_eq!(hook_address_from_table(&table, 0x1_0000_0000), None);
	}

	#[test]
	fn script_summaries_show_gating() {
		let any = Script::from_source("a.js".into(), "1;\n".into());
		assert!(describe_script(&any).contains("matches all URLs"));
		let gated = Script::from_source(
			"b.js".into(),
			"// ==UserScript==\n// @match *://example.com/*\n// @run-at document-start\n// ==/UserScript==\n".into(),
		);
		let summary = describe_script(&gated);
		assert!(summary.contains("document-start"), "{summary}");
		assert!(summary.contains("*://example.com/*"), "{summary}");
	}

	#[test]
	fn chromium_roles_come_from_the_type_flag() {
		let cmd = |args: &[&str]| args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
		assert_eq!(parse_role(&cmd(&["chrome.exe", "--type=renderer"])), "renderer");
		assert_eq!(parse_role(&cmd(&["chrome.exe", "--type=gpu-process"])), "gpu-process");
		assert_eq!(parse_role(&cmd(&["chrome.exe", "--type=utility", "--utility-sub-type=abc"])), "utility");
		// The main browser process has no --type flag at all.
		assert_eq!(parse_role(&cmd(&["chrome.exe", "--no-first-run"])), "");
		assert_eq!(parse_role(&cmd(&[])), "");
	}
}
