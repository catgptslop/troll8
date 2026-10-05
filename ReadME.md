# Troll8

Trying to make a dynamic library (i.e. .dll/.so) that you inject into a v8-based browser,
and gives APIs for more advanced things.
Main focus is on making cheats for some web games easier than before.
Not sure if I'll ever be able to bother to support SpiderMonkey or JavaScriptCore,
since its annoying to mod native apps in general without patching the actual source code and re-building the entire thing.

## Ideas and goals

- [ ] Iterate over GC objects and stuff to find certain ones you want to find (i.e. finding specific classes with certain fields)
- [ ] Support for SpiderMonkey/JSC
- [ ] Access to hidden properties
- [ ] No more PDBs, replace it with
