import { writable } from "svelte/store";

/** Bumped each time a browser finishes pairing; Settings re-reads its list. */
export const pairedVersion = writable(0);
