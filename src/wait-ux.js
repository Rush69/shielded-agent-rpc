// Gemini wait-UX checkpoints (pure, unit-tested): a long mixnet wait
// must reassure at 12s, offer a decision at 25s (keep waiting vs view
// recorded proof while the live run continues), and every failure
// verdict states outcome + stage + no-clearnet-fallback. Cancel copy
// is honest about whether the ~18 MB runtime is already cached, and
// retry always means a fresh gateway, never the same dead route.

export const REASSURE_AFTER_MS = 12000;
export const DECISION_AFTER_MS = 25000;

export function waitCheckpoint(elapsedMs) {
  if (elapsedMs >= DECISION_AFTER_MS) return 'decision';
  if (elapsedMs >= REASSURE_AFTER_MS) return 'reassure';
  return 'none';
}

export const REASSURANCE_COPY =
  'Still working — this is slower than a direct request by design: '
  + 'your request travels through several mixnet nodes so providers '
  + 'cannot see who is asking. Nothing has been sent directly.';

export const DECISION_COPY =
  'This is taking longer than usual — the Nym network may be thin '
  + 'right now. You can keep waiting for the live proof, or view the '
  + 'recorded proof (labelled, not live) while this live run keeps '
  + 'going in the background.';

export const RETRY_LABEL = 'Retry shielded — fresh gateway';

export function cancelCopy(runtimeCached) {
  return runtimeCached
    ? 'Cancelling stops waiting here. The ~18 MB runtime stays cached '
      + 'in this browser, so a retry should not download it again. '
      + 'A request already inside the tunnel finishes and its result '
      + 'is discarded.'
    : 'Cancelling stops waiting here. The ~18 MB runtime may not be '
      + 'fully cached yet, so the next try may download it again. '
      + 'A request already inside the tunnel finishes and its result '
      + 'is discarded.';
}

export function cancelledVerdict(runtimeCached) {
  return `Cancelled — nothing was sent directly as a fallback. ${cancelCopy(runtimeCached)}`;
}

// Classify where a failed attempt died, in plain stages matching the
// wait card (Step 1 download → Step 2 connect → Step 3 send).
export function failureStage(detail) {
  const d = String(detail || '');
  if (/downloading|runtime/i.test(d)) {
    return {
      stage: 'Step 1 of 3 · Downloading the privacy runtime',
      sent: false,
    };
  }
  if (/tunnel unavailable|tunnel setup|topology|nym api|gateway|insufficient|already initialised|client start|REST request/i.test(d)) {
    return {
      stage: 'Step 2 of 3 · Connecting to the Nym privacy network',
      sent: false,
    };
  }
  if (/timed out|timeout/i.test(d)) {
    return {
      stage: 'Step 3 of 3 · Sending through Nym (the exit or endpoint did not answer in time)',
      sent: true,
    };
  }
  return {
    stage: 'Step 3 of 3 · Sending through Nym',
    sent: true,
  };
}

// Failure verdict: outcome first, then the stage that failed, then
// the no-clearnet guarantee. Clearnet-baseline failures say so
// plainly instead of borrowing the shielded guarantee.
export function failureVerdict({ route, detail } = {}) {
  if (route === 'clearnet') {
    return 'Outcome: baseline check failed (this was the labelled '
      + 'without-Nym comparison). Stage: sending directly, on purpose. '
      + 'No shielded claim is made from this run.';
  }
  const { stage, sent } = failureStage(detail);
  return `Outcome: not verified — this shielded request did not complete. `
    + `Stage: ${stage}${sent ? '' : ' — your request never left this page'}. `
    + 'No clearnet fallback was used; nothing was sent directly.';
}
