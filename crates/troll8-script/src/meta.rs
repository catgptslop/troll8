//! One userscript: its source plus the `==UserScript==` metadata block.
//!
//! A script without a metadata block still runs: the file name becomes its
//! name, it matches every URL, and it runs at `document-end`. This mirrors
//! the forgiving behaviour of userscript managers rather than refusing to
//! run anything less than fully annotated.

use std::path::Path;

/// When a script runs, relative to page load.
///
/// The manager only *gates* on this value: whether `Start` truly lands before
/// any page script depends on when the host triggers the install (hook-based
/// entry), which is outside this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RunAt {
	/// `document-start`: as early as possible.
	Start,
	/// `document-end`: after the document parsed (default).
	#[default]
	End,
	/// `document-idle`: after `End` plus the page went quiet.
	Idle,
}

impl RunAt {
	fn parse(value: &str) -> Option<RunAt> {
		match value.trim().to_lowercase().as_str() {
			"document-start" => Some(RunAt::Start),
			"document-end" => Some(RunAt::End),
			"document-idle" => Some(RunAt::Idle),
			_ => None,
		}
	}
}

/// Parsed `==UserScript==` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
	/// `@name`, or the file name when absent.
	pub name: String,
	/// `@match` patterns. Empty means "every URL" (documented choice; see
	/// [`matches_url`]).
	pub matches: Vec<String>,
	/// `@run-at` (default `document-end`; unknown values fall back to it).
	pub run_at: RunAt,
	/// `@grant` entries, recorded for diagnostics. The Troll8 API surface is
	/// fixed (no per-script grants like GM_xmlhttpRequest), so these
	/// currently change nothing about what a script may call.
	pub grants: Vec<String>,
}

/// A loaded script: source plus metadata.
#[derive(Debug, Clone)]
pub struct Script {
	/// Display name (`@name` or file name).
	pub name: String,
	pub source: String,
	pub meta: Metadata,
}

impl Script {
	/// Build from a file name and its full text, parsing the metadata block.
	pub fn from_source(file_name: String, source: String) -> Self {
		let mut meta = parse_metadata(&source);
		if meta.name.is_empty() {
			meta.name = file_name.clone();
		}
		Script { name: meta.name.clone(), source, meta }
	}

	/// Whether this script runs for `url` in the given phase.
	pub fn runs_in(&self, phase: RunAt, url: &str) -> bool {
		self.meta.run_at == phase
			&& (self.meta.matches.is_empty() || self.meta.matches.iter().any(|p| matches_url(p, url)))
	}
}

/// Parse the first `==UserScript==` block in `source`.
fn parse_metadata(source: &str) -> Metadata {
	let mut meta = Metadata { name: String::new(), matches: Vec::new(), run_at: RunAt::End, grants: Vec::new() };
	let mut in_block = false;
	for line in source.lines() {
		let line = line.trim();
		let Some(comment) = line.strip_prefix("//") else {
			if in_block {
				break;
			}
			continue;
		};
		let comment = comment.trim();
		if !in_block {
			if comment == "==UserScript==" {
				in_block = true;
			}
			continue;
		}
		if comment == "==/UserScript==" {
			break;
		}
		let Some(rest) = comment.strip_prefix('@') else { continue };
		let (key, value) = match rest.find(char::is_whitespace) {
			Some(i) => (&rest[..i], rest[i..].trim()),
			None => (rest, ""),
		};
		match key.to_lowercase().as_str() {
			"name" if meta.name.is_empty() => meta.name = value.to_string(),
			"match" if !value.is_empty() => meta.matches.push(value.to_string()),
			"run-at" => {
				if let Some(phase) = RunAt::parse(value) {
					meta.run_at = phase;
				}
			}
			"grant" => meta.grants.push(value.to_string()),
			_ => {}
		}
	}
	meta
}

/// Chrome-style match-pattern test, simplified.
///
/// Supported: `<all_urls>`; `<scheme>://<host><path>` with `*` scheme (http
/// and https only, matching Chrome), `*` / `*.example.com` / exact hosts, and
/// `*` wildcards inside the path. Host comparison is case-insensitive; ports,
/// if present, compare verbatim. Anything else (including non-hierarchical
/// URLs like `about:blank`) does not match. A script with no `@match` lines
/// is treated as matching everything — that rule lives in [`Script::runs_in`],
/// not here.
pub fn matches_url(pattern: &str, url: &str) -> bool {
	if pattern == "<all_urls>" {
		return true;
	}
	let (scheme_pat, rest) = match pattern.split_once("://") {
		Some(pair) => pair,
		None => return false,
	};
	let (host_pat, path_pat) = match rest.find('/') {
		Some(i) => (&rest[..i], &rest[i..]),
		None => (rest, "/"),
	};
	let (scheme, rest) = match url.split_once("://") {
		Some(pair) => pair,
		None => return false,
	};
	let scheme = scheme.to_lowercase();
	if scheme_pat == "*" {
		if scheme != "http" && scheme != "https" {
			return false;
		}
	} else if scheme_pat.to_lowercase() != scheme {
		return false;
	}
	let (host, path) = match rest.find('/') {
		Some(i) => (&rest[..i], &rest[i..]),
		None => (rest, "/"),
	};
	let host = host.to_lowercase();
	let host_pat = host_pat.to_lowercase();
	let host_ok = if host_pat == "*" {
		!host.is_empty()
	} else if let Some(base) = host_pat.strip_prefix("*.") {
		host == *base || host.ends_with(&format!(".{base}"))
	} else {
		host_pat == host
	};
	if !host_ok {
		return false;
	}
	wildcard_match(path_pat, path)
}

/// `*`-wildcard match over `candidate`, anchored at both ends unless the
/// pattern starts/ends with `*`.
fn wildcard_match(pattern: &str, candidate: &str) -> bool {
	if pattern == "*" {
		return true;
	}
	let anchored_start = !pattern.starts_with('*');
	let anchored_end = !pattern.ends_with('*');
	let mut parts = pattern.split('*').filter(|p| !p.is_empty());
	let Some(mut part) = parts.next() else {
		return true;
	};
	let mut rest = candidate;
	if anchored_start {
		let Some(tail) = rest.strip_prefix(part) else {
			return false;
		};
		rest = tail;
		part = match parts.next() {
			Some(p) => p,
			None => return !anchored_end || rest.is_empty(),
		};
	}
	loop {
		let Some(i) = rest.find(part) else {
			return false;
		};
		rest = &rest[i + part.len()..];
		part = match parts.next() {
			Some(p) => p,
			None => return !anchored_end || rest.is_empty(),
		};
	}
}

/// Load every `.js` file in `dir` (sorted by file name) as a [`Script`].
///
/// A single unreadable file fails the whole load: silently skipping scripts
/// hides breakage, and the error names the file.
pub fn load_dir(dir: &Path) -> std::io::Result<Vec<Script>> {
	let mut entries: Vec<_> = std::fs::read_dir(dir)?
		.filter_map(|entry| entry.ok())
		.map(|entry| entry.path())
		.filter(|path| path.extension().is_some_and(|ext| ext == "js"))
		.collect();
	entries.sort();
	let mut out = Vec::with_capacity(entries.len());
	for path in entries {
		let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
		let source = std::fs::read_to_string(&path)?;
		out.push(Script::from_source(file_name, source));
	}
	Ok(out)
}

#[cfg(test)]
mod tests {
	use super::*;

	const HEADER: &str = "// ==UserScript==\n// @name  speedrun splits\n// @match *://*.example.com/*\n// @run-at document-start\n// ==/UserScript==\n";

	#[test]
	fn parses_the_block() {
		let script = Script::from_source("file.js".into(), format!("{HEADER}alert(1);\n"));
		assert_eq!(script.name, "speedrun splits");
		assert_eq!(script.meta.matches, vec!["*://*.example.com/*"]);
		assert_eq!(script.meta.run_at, RunAt::Start);
		assert!(script.runs_in(RunAt::Start, "https://www.example.com/game"));
		assert!(!script.runs_in(RunAt::End, "https://www.example.com/game"));
		assert!(!script.runs_in(RunAt::Start, "https://other.org/"));
	}

	#[test]
	fn defaults_without_a_block() {
		let script = Script::from_source("plain.js".into(), "alert(1);\n".into());
		assert_eq!(script.name, "plain.js");
		assert!(script.meta.matches.is_empty());
		assert_eq!(script.meta.run_at, RunAt::End);
		assert!(script.runs_in(RunAt::End, "https://anything.example/"));
	}

	#[test]
	fn match_patterns() {
		assert!(matches_url("<all_urls>", "https://a.b/c"));
		assert!(matches_url("*://*.example.com/*", "https://example.com/"));
		assert!(matches_url("*://*.example.com/*", "http://a.b.example.com/x"));
		assert!(!matches_url("*://*.example.com/*", "https://example.com.evil/x"));
		assert!(matches_url("https://example.com/game/*", "https://example.com/game/level1"));
		assert!(!matches_url("https://example.com/game/*", "http://example.com/game/level1"));
		assert!(!matches_url("*://example.com/*", "file:///etc/passwd"));
		assert!(!matches_url("*://example.com/*", "about:blank"));
		assert!(!matches_url("not a pattern", "https://example.com/"));
		assert!(matches_url("*://example.com/*/play", "https://example.com/a/b/play"));
		assert!(!matches_url("*://example.com/*/play", "https://example.com/a/b/play/x"));
	}

	#[test]
	fn loads_a_directory_in_order() {
		let dir = std::env::temp_dir().join(format!("troll8-script-test-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join("b.js"), "1;\n").unwrap();
		std::fs::write(dir.join("a.user.js"), format!("{HEADER}2;\n")).unwrap();
		std::fs::write(dir.join("notes.txt"), "ignored\n").unwrap();
		let scripts = load_dir(&dir).unwrap();
		assert_eq!(scripts.len(), 2);
		assert_eq!(scripts[0].name, "speedrun splits");
		assert_eq!(scripts[1].name, "b.js");
		std::fs::remove_dir_all(&dir).unwrap();
	}
}
