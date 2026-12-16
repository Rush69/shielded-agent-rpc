// Lazy shielded runtime chunk (viteChunkName: "mix-runtime").
//
// @nymproject/mix-tunnel owns a singleton worker + WASM instance:
// setupMixTunnel can only be called once per module instance, and
// after disconnectMixTunnel the WASM is unusable until page reload
// (SDK source comment). A tunnel rebuild therefore cannot reuse
// this module — gateway.js re-imports the built chunk under a
// cache-busting query (?gen=N) so the browser evaluates a fresh
// module instance with a fresh worker/WASM. This file exists so
// Vite emits that chunk under a deterministic name.
export * from '@nymproject/mix-fetch';
