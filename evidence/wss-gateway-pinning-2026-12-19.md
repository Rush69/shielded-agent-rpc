# WSS gateway pinning — v0.4.22 deployed, phone re-proof pending
19 Dec 2026. Phone PASS for v0.4.22 not yet claimed.

## Design
- Static CSP: no `wss:` scheme; only 8 exact entry-gateway origins
  (aethergate DE/NL/FR, lunardao gateway9/ro-23, finland-13 nym.cat,
  gw2.nymers.com, exits-nl-10 aurorasky) on :9001. Arbitrary direct wss
  is CSP-blocked from page load.
- At page load, topology fetch (validator.nymtech.net described) narrows
  to the subset (max 5) still listed as entry gateways via a second CSP
  meta (intersection). Setup passes chosen identity as
  `preferredGateway` + `clientId: shielded-v0422-pinned` (fresh client
  namespace so a previously registered non-pinned gateway in IndexedDB
  does not break migration — verified on an old browser profile).
- Rotation stays inside the pinned set; reload picks a fresh subset.
  If no static gateway remains in topology, shielded flows fail closed
  and a release update of the static set is needed. Topology fetch
  failure also fails closed. No silent arbitrary-wss fallback.
- Lockdown CSP keeps only the pinned exact origins.
- Residual: a script could still connect to a pinned gateway host
  itself; worker traffic remains invisible to Leak Guard (CSP restricts
  destinations). Entry gateway still sees client IP; destination sees
  query content.

## Evidence
- Unit tests 53/53 PASS (incl. pinning selection/CSP exact, no scheme).
- Node F1-F5 PASS via pinned gateway exit-node.finland-13.nym.cat
  (setup 13.9s; F1 block 149410796 13.6s; F2 $456.62 7.1s; F5 0 logs
  1.2s; F4 IP changed 7.1s; F3 Kilo HTTP 200 10.0s). One earlier run
  F3 Kilo 429 upstream, retry PASS.
- Browser (headless Chromium, local dist): arbitrary
  wss://ws.postman-echo.com/raw CSP-blocked (connect-src violation)
  before and after pinning; tunnel ready and 1/5 verified in UI run;
  old-profile migration PASS with new clientId. Control: live v0.4.21
  arbitrary wss OPEN+ECHO in same harness.

## Deploy plan (needs Rico gas + phone re-proof)
1. Merge branch, build into docs/, push, verify live v0.4.22 + CSP.
2. Rico phone: Judge demo, Wallet summary F3, Who sees me F4 to 5/5,
   Bypass test lockdown-proof-blocked, screenshot banner.
3. Update recorded evidence/hash/README/video/X only after phone PASS.
   If phone fails, revert to v0.4.21 freeze (disclosure stands).

## Phone re-proof outcome (19 Dec 2026 night)
- v0.4.22 deployed live; Node F1-F5 PASS and arbitrary wss CSP-blocked.
- Rico phone re-proof FAILED repeatedly: F1 timeout at Nym exit (54.7s),
  retry F1 61.6s failed, F2 6.3s failed, F5 tunnel unavailable 7.1s,
  0/5 verified. No clearnet fallback was used.
- Decision: revert live to freeze v0.4.21 (recorded phone run F1-F5 passed,
  video/X/YouTube remain valid). WSS pinning stays on branch
  fix/wss-gateway-pinning for a later wider gateway set attempt.
  Arbitrary-wss blind spot disclosure for v0.4.21 stands.
