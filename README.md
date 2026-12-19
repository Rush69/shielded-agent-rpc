# Shielded Agent RPC

BNB Chain Privacy Hackathon — Nym track. Deadline 16 Jan 2027 06:59 WIB.

**Positioning:** Shielded Agent RPC routes BNB Chain agent traffic through
Nym and makes the privacy tradeoff inspectable with a clearnet comparison
and routing report.

An AI agent that can read BNB Chain state without broadcasting who is asking.
Read-only on BSC testnet (default) and BSC mainnet (option): no wallet, no signing, no transactions, no funds. F3 LLM via free keyless endpoint through Nym, public facts only.

## What it is

A mobile-first agent console where every declared outbound flow leaves
through one egress gateway (`src/gateway.js`). In shielded mode the gateway
routes via the Nym mixnet (`@nymproject/mix-fetch`). Four tabs:

- **Console** — 3 example agent tasks, clearnet/shielded toggle, legible
  wait state (stage + elapsed + cancel, no fake progress), live flow log.
- **Leak Audit** — same IP-echo request clearnet vs shielded, side by side.
- **Routing Report** — coverage, per-flow latency medians, bypass check,
  declared exceptions, one-click JSON export.
- **Threat Model** — what is protected, what is not, enforcement limits.

## Flows

| ID | Flow | Route |
|----|------|-------|
| F1 | BNB Chain RPC (testnet chain 97 default / mainnet chain 56 read-only; 4-endpoint fallback per network, publicnode first; block + balance + WBNB totalSupply eth_call) | mixnet |
| F2 | BNB price (CoinGecko + Coinbase + Kraken fallback) | mixnet |
| F3 | Agent LLM call (free keyless Kilo AI Gateway anonymous free model primary, verified via Nym 2026-12-19; text.pollinations.ai fallback; prompt = public chain facts only; shielded-only, never clearnet baseline; planner fallback) | mixnet |
| F4 | IP echo (icanhazip.com + 5 fallbacks: checkip, ipify, httpbin, jsonip, Cloudflare trace) | mixnet (+ labelled clearnet baseline in Leak Audit) |
| F5 | BNB Chain log query · Nym-routed (shielded `eth_getLogs`, WBNB contract, latest 20 blocks testnet / 5 blocks mainnet, log query publicnode-only (bnbchain dataseed `eth_getLogs` disabled; anchor keeps 4-endpoint chain), range shown in log detail — not an explorer; rate-limit prone, failures pending) | mixnet |
| X1 | Static assets | clearnet exception, declared |
| X2 | Nym tunnel bootstrap | infrastructure exception, declared |

Verified definition: a flow is verified only after at least one
successful, response-validated shielded (mixnet) request in this
session — F5 only on its `eth_getLogs` response, never its anchor.
Verified does not mean every attempt succeeded, the route is still
healthy, or every possible request is leak-free. All 5 flows are configured; unverified stay pending.

## Enforcement, honestly

- **Gateway:** all app flows go through `shieldedRequest()`; undeclared
  flows are refused by policy.
- **Leak Guard:** detects and logs direct fetch / XHR / sendBeacon /
  WebSocket / EventSource / Worker creation on the main thread outside
  the gateway. Detection is not prevention. It cannot see inside
  workers (including the SDK worker), but CSP restricts worker
  connections to declared https hosts and pinned exact entry-gateway
  wss origins; arbitrary wss is blocked. CSP `worker-src 'self' blob:`
  limits worker scripts to this origin/blob.
- **CSP:** `connect-src` in `index.html` blocks direct https to
  unapproved destinations (bypass test proves it via
  `securitypolicyviolation`). Gateway pinning (v0.4.22): static CSP allows only 8 exact entry-gateway
  `wss://host:port` origins (no `wss:` scheme); at page load the app
  fetches Nym topology, narrows to the subset still listed in a second
  CSP meta (intersection), and passes the chosen gateway identity as
  `preferredGateway` with `forceTls` set. Arbitrary direct wss is
  CSP-blocked from page load.
  A script could still connect to a pinned gateway host itself. Rotation
  stays inside the pinned set — reload picks a fresh set.
  Destination-based, not transport-aware.
- No protection claimed against arbitrary malicious code, extensions,
  compromised runtimes, or OS traffic. Entry gateway sees the connecting
  IP; destinations see the exit IP and request content unless separately
  encrypted. On-chain activity remains public.

## Run

```bash
npm install
npm run dev      # http://127.0.0.1:5173
npm test         # unit tests: registry, gateway policy, report
npm run build    # static dist/; shielded runtime lazy-loaded on first
                 # shielded request, worker blob split into 3 MB parts
                 # by scripts/split-worker.mjs (GitHub push size limit)
```

BSC testnet by default; BSC mainnet read-only is one tap in the Judge
demo network toggle. No wallet connection, no signing, no real funds,
no private keys. Sample addresses/contracts are public read-only.

## Status v0.2.0 (16 Dec 2026)

- Today design system: exact color tokens, hero 30px / body 15px /
  metadata 12px / mono evidence, Console request -> proof -> log
  hierarchy (hero 2 sentences, active-request card, flow log latest 5 +
  View all), one primary yellow action per screen, tab bar icon+text
  with safe-area, honest empty states, failure banner above Proof so an
  F4 timeout mid-retry is never buried.
- F4 phone failure investigated: all 3 echo endpoints timed out shielded
  on phone (45s/24s/24s) while F1/F2 shielded worked. Node retest,
  3 tunnels: 14 echo hosts OK in batch 1; parallel requests queue inside
  the SDK and starve later attempts; sequential app-order requests to
  6 endpoints all OK in ~5-7s. Conclusion: exit-dependent, not
  plain-text handling. F4 chain expanded to 6 endpoints (added
  httpbin.org/ip, jsonip.com, Cloudflare trace; all CORS-verified),
  per-attempt shielded cap 45s -> 26s so fallback is reached sooner,
  extractIp parses {origin}/{ipString}/trace. Awaiting phone retest.

## Status v0.1.3 (16 Dec 2026)

- Phone retest: tunnel ready, F1/F2 shielded OK in real browser.
  F4 (api.ipify.org) timed out 24-36s shielded. Reproduced in Node:
  ipify timed out 4/4 through one mixnet exit (SDK ~24s operation
  timeout, tunnel then ExitSilent) but answered in 0.8s through
  another; icanhazip/checkip/ifconfig/ipinfo all answered. Echo
  reliability is exit-dependent, so F4 now declares a fallback chain
  (icanhazip.com -> checkip.amazonaws.com -> api.ipify.org), tries each
  once, logs every attempt. Awaiting phone retest of Leak Audit.

## Status v0.1.2 (16 Dec 2026)

- Phone test v0.1.1 FAIL diagnosed: CSP hostname allowlist
  (`*.nymtech.net`/`*.nym.com`) blocked the decentralized entry gateway
  (arbitrary community hostname) and Nym frontdoor topology hosts.
  Fixed: frontdoor/validator hosts added, `wss:` scheme allowed +
  `forceTls: true`, Leak Guard same-origin/URL-object false positives
  removed (runtime part fetches), WebSocket detection added, bypass
  PASS now requires a `securitypolicyviolation` event.
- Awaiting phone retest of tunnel in real browser.

- Kill-switch PASS in Node: mixFetch, BSC testnet RPC via mixnet, IP echo differs.
- Unit tests 7/7. Production build succeeds.
- v0.1 UI (GPT + Today review): first screen "Private RPC for BNB Chain
  agents" with Agent -> Nym mixnet -> BNB Chain path and one primary
  "Send shielded request" CTA; Routing Report as mobile flow cards with
  declared/configured/verified counts; plain-language tunnel status that
  always says whether the next request will be shielded; shielded runtime
  lazy-loaded only on first shielded request with honest stage labels.
- **Needs browser verification:** tunnel setup in a real browser, CSP
  allowlist completeness for Nym bootstrap/gateway hosts, bypass test
  actually blocked by CSP (securitypolicyviolation + external probe),
  mobile layout on Rico's phone. GitHub Pages may still need enabling
  (Settings -> Pages -> main + /docs).

## Status v0.2.2 (16 Dec 2026)

- Reliability: F1/F2/F5 get F4-style declared fallback chains, sequential
  attempts, every attempt logged, 26s per-attempt shielded cap (was 45s),
  one retry on the first endpoint with a fresh tunnel rebuild if the
  whole chain times out, and last-answering endpoint preferred next call.
- Response validation: HTTP 200 alone never verifies a flow. F1 requires
  a hex JSON-RPC result, F2 a parseable positive BNB/USD price from any
  provider shape, F5 an array result. This exposes F5 honestly: BscScan
  V1 is deprecated and Etherscan V2 free tier excludes chain 97, so F5
  stays pending until a keyed/keyless explorer API exists.

## Status v0.2.3 (16 Dec 2026)

- F4 gets the tunnel-rebuild retry F1/F2/F5 already had: phone test
  17:10 showed F1/F2 shielded ok, then all six IP-echo endpoints
  timed out on the same tunnel (exit died mid-session). If the whole
  F4 chain times out, the tunnel is rebuilt once and the first
  endpoint retried; every attempt stays logged.
- Per-attempt cap is now enforced by racing in the gateway, not by
  AbortSignal alone: one mixFetch attempt ran 104.4s despite a 26s
  signal cap (SDK ignores it). The cap also covers the body read,
  and tunnel setup/rebuild no longer eats the attempt cap.

## Status v0.2.4 (16 Dec 2026)

- F5 redefined (Today verdict): no keyless explorer API exists for
  chain 97, so F5 is no longer an explorer lookup. It is a shielded
  `eth_getLogs` query for the WBNB testnet contract
  (`0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd`, symbol verified
  on-chain) over the latest 20 blocks, labelled "F5 · BNB Chain
  Testnet log query · Nym-routed", showing query range, match count
  and latest matching block. Verified only after a successful
  Nym-routed query; it does not prove general anonymity.
- Endpoint evidence (clearnet probe 16 Dec): publicnode serves
  address-filtered `eth_getLogs` (59 logs/100 blocks) and rejects
  unfiltered queries; bnbchain data-seed answers -32005 "limit
  exceeded" for `eth_getLogs`. Chain: publicnode -> bnbchain s1 ->
  s2, error bodies logged invalid-response, never verified.
- BscScan/Etherscan hosts removed from the CSP allowlist.

## Status v0.2.5 (16 Dec 2026)

- P0 reliability (GPT v0.2.4 review): tunnel connect/recovery is
  single-flight — concurrent callers share one operation instead of
  failing fast or triggering parallel rebuilds. Every tunnel has a
  generation ID; a stale-generation failure cannot degrade or
  rebuild a newer tunnel that already recovered.
- Explicit tunnel states: idle / connecting / ready / degraded /
  recovering / failed. A shielded timeout marks the route degraded;
  recovery runs before the next shielded request. Bootstrap setup
  gets two bounded attempts with jittered backoff (0.5–4s cap +
  jitter, also between shielded fallback attempts).
- No clearnet fallback, ever: a failed shielded request is reported
  not sent. Clearnet exists only as the explicitly labelled Leak
  Audit / baseline comparison the user chooses.
- F1 chain-status request is repeatable from the same button with
  fresh evidence each run.
- F5 wording tightened: "BNB Chain Testnet event log query",
  routing "executed via Nym mixnet", evidence VERIFIED — NYM
  SUCCESS only after a successful mixnet `eth_getLogs` response
  (the `eth_blockNumber` anchor alone no longer counts F5 as
  verified in Proof/Report). The query scans the latest 20 blocks
  (inclusive block range) — not the latest 100 matching log
  entries; match count is however many WBNB logs fall in range.

## Status v0.2.6 (16 Dec 2026)

- Tunnel rebuild fix (phone evidence: generations 9/10 failed in
  0.7–0.9s, "setupMixTunnel can only be called once per WASM
  module instance"). The SDK owns a singleton worker/WASM per
  module instance and disconnect makes it unusable until page
  reload, so every setup attempt — first, bootstrap retry, and
  rebuild — now runs on a fresh module instance: the built
  `mix-runtime.js` chunk (deterministic name) is re-imported
  under a cache-busting `?gen=N` query, giving a new worker/WASM
  each time. The ~18 MB worker parts keep their URLs and stay
  HTTP-cached. A failed setup instance is discarded, never
  reused; disconnect of the old instance is best-effort and
  capped at 5s so a dead exit cannot hang recovery.

## Status v0.2.7 (16 Dec 2026)

- Bootstrap CSP fix (phone evidence: repeated "failed to resolve
  a query to nym API: REST request error sending request" +
  60s setup timeouts, while other sessions connected fine).
  Root cause found in the SDK WASM strings: the client rotates
  across SEVEN hardcoded Nym API/frontdoor hosts
  (validator.nymtech.net, nym-frontdoor.vercel.app,
  nym-frontdoor.global.ssl.fastly.net,
  nymvpn-frontdoor.global.ssl.fastly.net,
  cdn1.media-platform.net, nymvpn.com,
  edge1.streaming-gateway.com) — our CSP allowlisted only
  three, so bootstrap failed whenever rotation picked a
  blocked host. All seven verified live with CORS `*` on
  16 Dec; CSP now allowlists all seven plus the SDK's DoH
  endpoints (9.9.9.9 / 1.1.1.1 / 8.8.8.8). No SDK option
  exists to configure API/topology endpoints
  (SetupMixTunnelOpts has preferredGateway/preferredIpr/
  dohEndpoints/connectTimeoutMs only); the host list is
  compiled into the WASM. Declared infrastructure exception,
  same class as before — no application data goes to these
  hosts, only topology discovery.

## Status v0.2.8 (16 Dec 2026)

- Recorded evidence panel (Today review): genuine successful
  phone captures from 2026-12-16 (F1 block 148,774,487 + F2
  $431.48 at 14:55 v0.1.2; F4 SOURCE IP CHANGED at 15:21
  v0.2.0, IPs redacted; F1+F2 verified at 17:05 v0.2.2) shown
  in the Routing Report labelled "Recorded, not live" with
  timestamp/build/flow/route/latency. Recorded runs never
  count toward session verified coverage; current live tunnel
  state/failure is shown separately, with a live-retry button.
- Bypass-denied proof stays a live check only: PASS requires
  a browser securitypolicyviolation (connect-src) event for
  the deliberate direct fetch; bare failure = failed-unproven.

## Status v0.2.9 (16 Dec 2026)

- Gemini UX audit implemented: 1-click Judge demo preset above the
  fold (clearnet IP baseline → shielded chain status + BNB price →
  shielded IP, verdict first, honest partial/fail), status strip with
  verified-this-session badge, plain labels before flow codes
  (Chain status check (F1) etc.), plain tunnel wait stages
  (download → connect → send), failure banner recovery actions
  (Retry shielded / See recorded evidence), proof verdict first.
  Claims unchanged: verified only after live Nym success, recorded
  evidence separate and labelled, no clearnet fallback.

## Status v0.3.0 (16 Dec 2026)

- Gemini wait UX implemented pure: 12s reassurance checkpoint in the
  wait card, 25s decision (keep waiting for live proof vs view
  recorded proof — labelled, not live — while the live run continues
  in the background, never cancelled by switching tabs), failure
  verdict = outcome + plain stage (download/connect/send) +
  no-clearnet-fallback, cancel copy honest about whether the ~18 MB
  runtime is already cached, and retry always arms a fresh gateway
  (tunnel rebuild on a fresh runtime instance, consumed once).
  Claims unchanged: verified only after live Nym success.

## Status v0.3.2 (16 Dec 2026)

- F5 clearnet baseline fix: phone Judge demo died 'Failed to
  fetch' on every RPC endpoint although CSP allowlisted them and
  CORS * verified from VM. Chain is now publicnode first (only
  keyless endpoint verified serving eth_getLogs) + 443
  bsc-testnet.bnbchain.org (no :8545) + s1/s2, CSP updated, and
  the gateway retries the first endpoint once after a transient
  network error, not only after a timeout.

## Status v0.3.1 (16 Dec 2026)

- Gemini highest-impact: Judge demo is now a complete rubric
  checklist — source-IP diff (F4), F1/F2/F5 shielded results with a
  clearnet-baseline vs Nym latency table (labelled baseline runs
  first, total attempt time, privacy cost only when both sides
  ran), and the bypass test automatic as the final step. PASS
  only when all five items pass; failed/missing items stay named
  as pending in the checklist. Recorded evidence renders the same
  verdict template from captured data only (IP diff + F1/F2;
  F5/bypass/clearnet latency pending there too, labelled not live).

## Status v0.3.4 (16 Dec 2026) — Cemong AI-SQA fixes: precise CSP/threat wording, narrowed claims, bypass blockedURI match, active WBNB sample + eth_call totalSupply, SDK pinned 3.1.2, viem removed, recorded hash + reliability note, baseline-correlation disclosure.

## Status v0.3.3 (16 Dec 2026)

- Cancel fix: phone Judge demo Cancel looked dead during tunnel
  setup (Step 2) because ensureTunnel ignored the abort signal
  and the caller waited out the 60s setup race. The wait now
  races the abort signal and returns immediately (setup may
  finish in the background single-flight; the cancelled run
  sends nothing, no clearnet fallback), F1/F5 stop between
  their two requests on cancel, bypass test honours cancel,
  and the button gives immediate 'Cancelling…' feedback with a
  larger tap target.

## Status v0.3.5 (16 Dec 2026) — Cemong reaudit fixes: recorded checklist test green (PASS 5/5, not live), recorded hash now canonical-JSON verifiable in tests, recorded judge data single-run (22:41) not mixed, README act→read, worker/wss disclosure, Leak Guard wraps XHR/sendBeacon/EventSource/Worker, verified definition explicit, old docs/assets chunks removed.

## Status v0.4.0 (16 Dec 2026) — Cemong road-to-100
- BNB mainnet read-only option (chain 56): F1/F5 endpoints per network, WBNB mainnet contract, F5 range 5 blocks; no signing/funds. Mainnet eth_getLogs rate-limit prone (verified probes) — pending until live success.
- F3 LLM live via Nym: free keyless Pollinations endpoint (verified 200 + CORS *), public-facts prompt, shielded-only; deterministic planner with explicit plan + activity read.
- Reliability panel: multi-run Judge history (2 PASS / 1 PARTIAL recorded phone runs + this-device runs in localStorage), pass-rate with denominator, small sample stated.
- Clearnet lockdown: second stricter CSP removes declared hosts after baseline; declared-host probe must fire securitypolicyviolation to count proven.
- Evidence artifacts in `evidence/` (recorded, reliability, flow registry, SHA256SUMS; regenerate `node scripts/make-evidence.mjs`). Git tag remains maintainer action.

## Status v0.4.1 (16 Dec 2026) — Cemong v0.4.0 audit fixes
- README stale testnet-only line corrected: testnet default, mainnet read-only one tap.
- Judge demo network toggle moved above the Judge demo button, larger tap
  targets, mainnet highlighted; Judge button label names the selected
  network so a judge sees testnet vs mainnet read-only before running.

## Status v0.4.2 (16 Dec 2026) — mobile overflow fix
- Threat Model text clipped at left edge on phone (video 23:45): page wider than viewport. CSS now clips horizontal overflow, wraps long tokens anywhere in cards/lists/boundary rows, lets flex/grid children shrink (min-width:0), wraps buttons, fixed-layout latency table.

## Status v0.4.3 (16 Dec 2026) — no zoom
- Viewport maximum-scale=1, user-scalable=no + touch-action: manipulation (like CurveNest), on top of v0.4.2 mobile overflow fix.

## Status v0.4.4 (16 Dec 2026) — Gemini UI pure
- Segmented network toggle inside Judge card above CTA; sticky network badge; fresh load defaults testnet (no persistence); star removed, neutral labels; toggle locked while running; verdict stamped with network; recorded scope labelled testnet-only; manual controls collapsed below Proof; intro shortened. Includes v0.4.2 overflow + v0.4.3 no-zoom.

## Status v0.4.5 (17 Dec 2026) — count labels disambiguated
- Session badge / Proof / Routing Report now say "x/5 flows verified live this session" (declared flows F1–F5). Judge demo headline says "x/5 Judge checklist items passed (checklist items = IP diff + F1/F2/F5 + CSP bypass, not the F1–F5 flow count)" — the two x/5 counts are different sets (checklist has no F3, adds bypass), so they can legitimately differ (e.g. 1/5 flows vs 2/5 checklist).

## Status v0.4.6 (17 Dec 2026) — sticky badge overlap fix
- Sticky topbar got defined padding/bottom edge/shadow; html scroll-padding-top and section/card scroll-margin-top reserve the full topbar height (176px, 216px on narrow phones) so section titles land below the badge strip, never underneath. Tab switches start at top.

## Status v0.4.7 (17 Dec 2026) — Today Report/Threat polish
- Presentation only: sticky header compacts on scroll; Routing Report
  separates live selected-network session scope from recorded BSC testnet
  evidence; per-flow detail is in collapsible cards with status summary
  visible. Threat Model is three collapsible sections (Protected / Not
  protected / Enforcement limits), with the specific source-IP claim:
  hidden from the destination via the tested Nym route, while the entry
  gateway still sees the connecting IP. Routing, CSP, flows and evidence
  logic unchanged. Phone Judge re-proof required before replacing v0.4.6
  as frozen.

## Status v0.4.8 (17 Dec 2026) — shared verified count
- Phone bug: header badge showed 1/5 flows while Routing Report showed
  0/5 when Report was opened mid-run — badge updated per log entry,
  Report headline only on tab switch. Both now derive the identical
  count from the same log (proofFromLog), and the Report headline is
  updated live on every log entry.

## Status v0.4.9 (17 Dec 2026) — header ghost fix
- Phone video: scrolled text ghosted through the sticky header during
  collapse. Topbar was translucent rgba + backdrop blur and animated
  its padding/font-size; it is now fully opaque, full-bleed (inner
  content centred), no backdrop filter, collapse is instant, and the
  compact toggle uses scroll hysteresis (compact >72px, expand <24px)
  so it cannot oscillate around one threshold.

## Status v0.4.10 (17 Dec 2026) — static header, collapse removed
- Phone video 10:20: header still ghosted/overlapped during collapse
  after the v0.4.9 opaque fix. Collapse removed entirely: topbar is
  static (scrolls away with the page), fully opaque, full-bleed, no
  scroll listener, no header-compact state. Status pills (tunnel /
  verified count / network) remain in the header at page top.

## Status v0.4.11 (17 Dec 2026) — Report hierarchy simplified
- Phone screenshot 10:26: Routing Report read as one dense wall (scope
  cards, claim paragraph, reliability list and full recorded-evidence
  block all expanded above the flow cards). Summary first now:
  coverage, pending, counts, live/recorded scope, actions; compact
  flow summaries; verified-definition + claim, reliability history,
  recorded evidence and enforcement/JSON are collapsed sections
  (recorded summary still labelled not-live; wait-state "view recorded
  proof" opens it). Threat headings are plain English (Protected /
  Not protected / Enforcement limits). Presentation only; routing,
  CSP, flows and evidence logic unchanged.

## Status v0.4.12 (17 Dec 2026) — Report counts/pending same proof
- Phone screenshot 10:33 mainnet mid-run: badge/headline 2/5,
  Verified(session) 3, pending still listing verified flows — Report
  elements refreshed at different moments (badge/headline per log
  entry, pending/flow cards only on tab switch). Now one proof drives
  per-flow verified flags, pending list and coverage count in
  buildReport(), proof counts declared flows only, and
  applyReportSummary() re-derives headline + counts + pending +
  flow-card status live on every log entry. Routing/CSP/flows/
  evidence logic unchanged.

## Status v0.4.13 (17 Dec 2026) — audit fixes
- F4 garbage/challenge bodies no longer count verified: only a parseable
  IP verifies, and IPv6 validation is strict (junk like `::::` rejected).
- F1/F5 verified evidence is network-scoped: testnet success does not
  verify a mainnet-scoped Report headline (and vice versa); pending
  labels say verified-on-other-network instead of a contradictory ok.
- Judge latency overhead is signed honestly when clearnet is slower.
- Failure-banner retry is inert mid-run; tunnel setup timer is cleared
  on settle; F5 log validation requires hex block numbers and addresses.

## Status v0.4.14 (17 Dec 2026) — remaining small audit fixes
- Leak Audit has the same wait card as Console runs: stage, elapsed,
  12s reassurance, 25s keep-waiting/recorded decision, and Cancel
  wired to an abort signal for both clearnet and shielded echoes.
  A cancelled Leak Audit claims no source-IP proof.
- Failure banner + red proof card now cover http-* and
  invalid-response outcomes, not only 'failed' — a flow failing on
  every endpoint with HTTP errors no longer fails quietly.
  Intermediate fallback failures clear when a later attempt succeeds.
- Report detail stays live mid-run: flow-card grid/trace/JSON,
  enforcement + full JSON, reliability history and recorded
  live-state update in place on every log entry, preserving
  expanded sections instead of going stale until tab switch.
- Judge latency is definition-consistent: flow entries carry
  latencyMs (total wait), setupMs (tunnel setup/rebuild) and
  routingMs (backoff + request). Judge/report latency compares
  routingMs, excluding one-time setup on success AND failure
  (previously failed setup counted, successful setup did not).
  Retry backoff counts as routing wait; zero routing time renders
  '—', never a fake-fast 0.0s.

## Status v0.4.15 (17 Dec 2026) — Today phone polish
- Version pill in header status strip (was JSON/report only).
- Coverage "0 of 5" muted; green only when flows verified.
- Micro-text 12→13px, tabbar 11→12px, bottom padding raised.
- No routing/CSP/evidence change. Unit 45/45.

## Status v0.4.16 (17 Dec 2026) — F1 contradiction fix (Today review)
- One shared per-flow status definition: a flow counts verified only
  while its latest shielded evidence attempt succeeded (F1:
  eth_blockNumber; F5: eth_getLogs). A later failed/invalid shielded
  attempt returns it to pending; an earlier success or a clearnet
  success never keeps it verified.
- Header badge, Report count + pending list and Judge checklist
  per-flow status all derive from that definition, so they cannot
  contradict (header 4/5 incl. F1 while Judge had F1 pending).
- F1 balance/supply sub-requests are evidence-tagged and never
  verify/un-verify F1. No routing/CSP change. Unit 46/46.

## Status v0.4.17 (17 Dec 2026) — F1 tunnel vs invalid (Today review)
- Tunnel setup failure is its own status `tunnel-unavailable`
  ("not verified — Nym tunnel unavailable", request never sent),
  never conflated with an endpoint `invalid-response`. The
  endpoint fallback chain stops there instead of repeating setup
  per endpoint; banner retry rebuilds on a fresh gateway.
- Invalid/HTTP-error bodies log the JSON-RPC error code + message
  (truncated, IP-shaped strings redacted) in detail + `rpcError`,
  so shared-exit rate-limit (-32005) is diagnosable from evidence.
- Whole chain invalid-response (shielded only): one bounded retry
  of the first endpoint on a fresh tunnel/new exit. No clearnet
  fallback. Unit 47/47.

## Status v0.4.18 (17 Dec 2026) — F5 range shrink (Today review)
- Testnet F5 `eth_getLogs` range 100 -> 20 blocks after phone
  runs hit RPC -32005 limit exceeded; mainnet stays 5.
  ~59 logs/100 blocks verified 16 Dec, so 20 should still
  return real matches. Whether 20 clears the bnbchain
  fallbacks is unproven until phone retest. Routing/CSP/
  evidence rules unchanged.

## Status v0.4.19 (17 Dec 2026) — F5 publicnode-only log query
- Phone retest v0.4.18: F5 clearnet baseline still -32005 in
  0.9s at 20-block range. Diagnosis: range was never the
  variable on bnbchain fallbacks — dataseed `eth_getLogs` is
  disabled (fails even at 1 block); only publicnode serves
  logs. Walking doomed fallbacks masked publicnode's own
  answer in the headline and wasted shielded attempts.
- v0.4.19: F5 log-query attempts go to publicnode only
  (testnet + mainnet); the `eth_blockNumber` anchor keeps
  the 4-endpoint chain. Every log-query log detail now
  shows range from-to blocks, success or failure. Range
  stays 20 testnet / 5 mainnet. Routing/CSP/evidence rules
  unchanged; verified only on validated shielded
  `eth_getLogs`. If publicnode itself rate-limits the
  source/exit IP, F5 still fails honestly — no guarantee.

## License
MIT — see LICENSE.

## Status v0.4.20 (18 Dec 2026) — mandatory lockdown proof, recorded v0.4.19, F3 wording

- Bypass PASS now requires mandatory clearnet lockdown first, then
  BOTH declared-host and unapproved-host direct fetches blocked by
  CSP securitypolicyviolation (Judge demo final step, Routing
  Report run, standalone bypass button). Unapproved-only block is
  reported failed-unproven. Worker/wss blind spot unchanged, disclosed.
- Recorded evidence updated: v0.4.19 phone Judge PASS testnet +
  mainnet read-only + Leak PASS (17 Dec), labelled Node record run
  18 Dec with exact numbers, F3 failure recorded honestly.
- F3 prompt wording neutralized: old wording was rejected by the
  provider prompt filter (HTTP 400, reproduced 18 Dec); new wording
  passes the filter (provider free-rate-limit was next response).
  Shielded F3 success still pending phone proof on v0.4.20.
- Phone proof needed: Judge demo (lockdown final step) + F3 run.

## Status v0.4.21 (19 Dec 2026) — hard setup timeout, cancel invalidation, F3 Kilo

- Phone 19 Dec v0.4.20: Judge testnet PASS 5/5 checklist; manual
  F3 tunnel-unavailable fail-closed; fresh-gateway retry hung
  862.3s at connecting and a fresh session setup took 484.4s
  (module load was uncapped — only setupMixTunnel had a race).
- Fix: one 100s hard deadline for the whole tunnel setup
  (disconnect + ~18 MB module load + setupMixTunnel/describe
  nodes, bounded attempts together). On timeout or Cancel the
  generation is invalidated: the zombie setup result is
  discarded, progress stops, and retry starts a genuinely fresh
  generation. Fail-closed throughout, no clearnet fallback.
- F3: Pollinations anonymous tier rejects shared Nym exit IPs
  (HTTP 400 prompt-filter page / 403, measured 18-19 Dec via
  Nym; LLM7/OVH anonymous quotas also exhausted at shared
  exits). Primary is now Kilo AI Gateway anonymous free model
  `liquid/lfm-3-1.7b:free` (verified via Nym 19 Dec, HTTP 200),
  Pollinations kept as declared fallback, per-endpoint model
  override in the gateway, CSP allowlist updated.
- Node record run 19 Dec v0.4.21 endpoints: F1-F5 passed
  (F1 block 149,341,183; F2 $454.01; F5 0 logs; F4 IP changed;
  F3 Kilo summary HTTP 200).
- Recorded phone run 19 Dec 2026 v0.4.21: F1-F5 passed on BSC
  testnet (Rico phone session = Rico's own phone, 14:15-14:21 WIB;
  recorded evidence, not a live demo; IPs redacted). Honest
  sequence: first connection failed bounded fail-closed, retry
  F1/F2 passed, F3 Kilo summary 8.6s, F4 source IP differed
  (21.6s), F5 passed. Unit tests 52/52.
- Evidence: `evidence/recorded-evidence.json`, contentSha256
  `ae0a7635afd8af70f341efcc2ea04f571aea4cf2cf096a2aefec6fea8090be23`
  (verify with `sha256sum -c SHA256SUMS` in `evidence/`).
- Limits, stated plainly: Nym does not hide query content from
  the destination - the exit/destination sees the query; the
  entry gateway still sees the client IP; timing correlation is
  reduced, not eliminated; worker/wss blind spots disclosed.
  Read-only: no wallet, signing, or funds.


## Status v0.4.22 (19 Dec 2026) — wss gateway pinning, phone re-proof pending

- External bypass probe found arbitrary direct `wss:` could bypass
  Nym in v0.4.21 (disclosed blind spot). v0.4.22 pins CSP to exact
  entry-gateway wss origins only; arbitrary wss is CSP-blocked.
- Branch evidence: unit tests 53/53, Node F1-F5 PASS via pinned
  gateway, headless browser arbitrary wss CSP-blocked + tunnel ready.
- Phone re-proof v0.4.22 is PENDING. Recorded phone evidence above
  remains v0.4.21; do not claim phone PASS for v0.4.22 yet.
- Freeze/revert path: v0.4.21 remains the fallback if phone fails.
