//! Wanted symbols: demangled keys plus the filters that select overloads.
//!
//! A demangled key alone rarely identifies one function: `Object::Set` has
//! siblings taking indices where we need the `(Context, Value, Value)`
//! shape. Matching runs against whitespace-collapsed demangled text, so
//! filters are written with natural spacing here and compared robustly.
//! Anything still ambiguous (or missing) is reported with its full candidate
//! list instead of guessed — a wrong address crashes browsers.

/// One table entry we know how to consume.
pub struct WantedKey {
	/// Canonical name, e.g. `v8::Object::SetPrivate`.
	pub demangled: &'static str,
	/// Cheap prefilter on the DECORATED name (no demangler call unless this
	/// matches). `None` means every public symbol is a candidate.
	pub decorated_hint: Option<&'static str>,
	/// Required substrings of the demangled text (whitespace-insensitive).
	pub must_contain: &'static [&'static str],
	/// Excluded substrings. Used to kill overload families (index-keyed
	/// siblings when the value-keyed shape is needed).
	pub must_not_contain: &'static [&'static str],
}

/// How a key resolved (or why it did not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
	/// Exactly one candidate survived the filters.
	Unique,
	/// Nothing matched (or filters killed everything).
	Missing,
	/// Several survived; refining needs the printed candidate list.
	Ambiguous,
}

/// Collapse every whitespace run: `a  b` and `a b` compare equal.
pub fn collapse_ws(text: &str) -> String {
	text.split_whitespace().collect::<Vec<_>>().concat()
}

/// Reduce demangled candidates to those matching `key`, then classify.
pub fn resolve_key<'a>(key: &WantedKey, candidates: &[&'a str]) -> (Resolution, Vec<&'a str>) {
	let mut kept: Vec<&str> = candidates
		.iter()
		.filter(|text| {
			let flat = collapse_ws(text);
			key.must_contain.iter().all(|need| flat.contains(&collapse_ws(need)))
				&& key.must_not_contain.iter().all(|ban| !flat.contains(&collapse_ws(ban)))
		})
		.copied()
		.collect();
	kept.sort_unstable();
	kept.dedup();
	match kept.len() {
		0 => (Resolution::Missing, Vec::new()),
		1 => (Resolution::Unique, kept),
		_ => (Resolution::Ambiguous, kept),
	}
}

/// Every function the engine layers consume today: hidden properties, the
/// script-world ops, and the isolate-capture hook target (`NewFromUtf8`
/// takes the isolate first and Blink calls it constantly).
pub const WANTED_KEYS: &[WantedKey] = &[
	WantedKey {
		demangled: "v8::Isolate::GetCurrent",
		decorated_hint: Some("Isolate@v8@@"),
		must_contain: &[],
		// The (Local<Context>) sibling, if present, is not the bare isolate accessor.
		must_not_contain: &["Context"],
	},
	WantedKey { demangled: "v8::Object::SetPrivate", decorated_hint: Some("Object@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey { demangled: "v8::Object::GetPrivate", decorated_hint: Some("Object@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey { demangled: "v8::Object::DeletePrivate", decorated_hint: Some("Object@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey {
		demangled: "v8::Private::New",
		decorated_hint: Some("Private@v8@@"),
		// The named overload (hidden properties need per-key symbols).
		must_contain: &["String"],
		must_not_contain: &[],
	},
	WantedKey {
		demangled: "v8::Undefined",
		decorated_hint: Some("Undefined@v8@@"),
		must_contain: &[],
		must_not_contain: &[],
	}, // NOTE: header-inline in current builds (no public symbol exists);
	   // expect MISSING. The backend path is eval("undefined") once eval works.
	WantedKey { demangled: "v8::String::NewFromUtf8", decorated_hint: Some("String@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey {
		demangled: "v8::Value::ToString",
		decorated_hint: Some("Value@v8@@"),
		// The context-taking shape the backend calls.
		must_contain: &["Context"],
		must_not_contain: &[],
	},
	WantedKey { demangled: "v8::String::WriteUtf8", decorated_hint: Some("String@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey {
		demangled: "v8::Object::New",
		decorated_hint: Some("Object@v8@@"),
		must_contain: &[],
		// The 5-argument overload (with properties arrays) is not the plain `{}` maker.
		must_not_contain: &["unsigned"],
	},
	WantedKey {
		demangled: "v8::Object::Set",
		decorated_hint: Some("Object@v8@@"),
		must_contain: &["Object::Set(class v8::Local<class v8::Context>, class v8::Local<class v8::Value>, class v8::Local<class v8::Value>)"],
		must_not_contain: &[],
	},
	WantedKey {
		demangled: "v8::Object::Get",
		decorated_hint: Some("Object@v8@@"),
		must_contain: &["Object::Get(class v8::Local<class v8::Context>, class v8::Local<class v8::Value>)"],
		must_not_contain: &[],
	},
	WantedKey { demangled: "v8::Context::New", decorated_hint: Some("Context@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey { demangled: "v8::Context::Enter", decorated_hint: Some("Context@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey { demangled: "v8::Context::Exit", decorated_hint: Some("Context@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey { demangled: "v8::Script::Compile", decorated_hint: Some("Script@v8@@"), must_contain: &[], must_not_contain: &[] },
	WantedKey {
		demangled: "v8::Script::Run",
		decorated_hint: Some("Script@v8@@"),
		must_contain: &[],
		// The (Context, Data) overload supplies options; plain evaluation is the 1-argument form.
		must_not_contain: &["Data"],
	},
	WantedKey {
		demangled: "v8::FunctionTemplate::New",
		decorated_hint: Some("FunctionTemplate@v8@@"),
		must_contain: &[],
		must_not_contain: &[],
	},
	WantedKey {
		demangled: "v8::FunctionTemplate::GetFunction",
		decorated_hint: Some("FunctionTemplate@v8@@"),
		must_contain: &[],
		must_not_contain: &[],
	},
];

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn collapse_makes_spacing_irrelevant() {
		assert_eq!(collapse_ws("a  b\tc"), "abc");
	}

	#[test]
	fn unique_missing_and_ambiguous() {
		let key = WantedKey { demangled: "k", decorated_hint: None, must_contain: &["Set("], must_not_contain: &["int"] };
		let (r, v) = resolve_key(&key, &["x Set(y)", "x Set(int)"]);
		assert_eq!(r, Resolution::Unique);
		assert_eq!(v, vec!["x Set(y)"]);
		let (r, _) = resolve_key(&key, &["x Set(int)"]);
		assert_eq!(r, Resolution::Missing);
		let (r, v) = resolve_key(&key, &["x Set(y)", "x Set(y)"]);
		assert_eq!(r, Resolution::Unique, "dedup before counting: {v:?}");
		let (r, v) = resolve_key(&key, &["x Set(y)", "x Set(z)"]);
		assert_eq!(r, Resolution::Ambiguous);
		assert_eq!(v.len(), 2);
	}

	#[test]
	fn overload_filters_select_shapes() {
		let get = WANTED_KEYS.iter().find(|k| k.demangled == "v8::Isolate::GetCurrent").unwrap();
		let found = [
			"public: static class v8::Isolate * __cdecl v8::Isolate::GetCurrent(void)",
			"public: static class v8::Isolate * __cdecl v8::Isolate::GetCurrent(class v8::Local<class v8::Context>)",
		];
		let (r, v) = resolve_key(get, &found);
		assert_eq!(r, Resolution::Unique);
		assert!(v[0].ends_with("(void)"), "{v:?}");

		let set = WANTED_KEYS.iter().find(|k| k.demangled == "v8::Object::Set").unwrap();
		let found = [
			"public: struct v8::Maybe<bool> __thiscall v8::Object::Set(class v8::Local<class v8::Context>, class v8::Local<class v8::Value>, class v8::Local<class v8::Value>)",
			"public: struct v8::Maybe<bool> __thiscall v8::Object::Set(class v8::Local<class v8::Context>, unsigned int, class v8::Local<class v8::Value>)",
		];
		let (r, v) = resolve_key(set, &found);
		assert_eq!(r, Resolution::Unique);
		assert!(v[0].contains("Local<class v8::Value>, class v8::Local<class v8::Value>"), "{v:?}");
	}
}
