/**
 * Basically just me trying to write API definitions
 */

declare namespace Troll8 {
	function getHiddenProperty(obj: unknown, name: string): void;
	function setHiddenProperty(obj: unknown, name: string, value: unknown): void;
	function getHiddenProperties(obj: unknown): Record<string, unknown>;
	// TODO: getgc-like function that lets you get references to classes/functions

	// TODO: scripts should have a sloppy mode-like thing that lets them use caller,
	// even if the function is in strict mode
	// https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Function/caller
	function getCaller(fn: Function): Function;
}
