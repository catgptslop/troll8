# Troll8

Trying to make a dynamic library (i.e. .dll/.so) that you inject into a v8-based browser,
and gives APIs for more advanced things.
Main focus is on making cheats for some web games easier than before.
Not sure if I'll ever be able to bother to support SpiderMonkey or JavaScriptCore,
since its annoying to mod native apps in general without patching the actual source code and re-building the entire thing.
Note that there's a local path in `crates\troll8-gui\Cargo.toml` to `injeqt`,
just clone `https://github.com/6x68/Injeqt`, update the path, and it should build,
no real code execution yet due to goobener catgpt never bothering to implement that.

## Injector GUI

`cargo run -p troll8-gui`: pick the browser process (or type a PID), point at
the built `troll8.dll`/`.so` (it defaults to the one next to the GUI binary,
or drop a library onto the window), and hit Inject. Uses the cross-platform
[Injeqt](https://github.com/6x68/Injeqt) crate, so the same UI drives Windows/macOS/Linux.

## Ideas and goals

- [ ] Iterate over GC objects and stuff to find certain ones you want to find (i.e. finding specific classes with certain fields)
- [ ] Support for SpiderMonkey/JSC
- [ ] Access to hidden properties
- [ ] No more PDBs, replace it with signatures.
