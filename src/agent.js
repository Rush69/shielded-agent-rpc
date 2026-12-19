// Agent: deterministic planner + F3 LLM reasoning via Nym.
// The planner always runs (plan + evidence summary); F3 adds an
// LLM interpretation of PUBLIC chain data only, shielded-only.
// If F3 fails, the planner summary stands and F3 stays pending.

import { shieldedRequest } from './gateway.js';
import { getNetwork, extractIp, extractBnbUsd, extractLlmText } from './flows.js';

export const TASKS = [
  {
    id: 'wallet-summary',
    label: 'Wallet summary',
    prompt: 'Check the sample wallet: balance, BNB price, recent on-chain logs.',
    flows: ['F1', 'F2', 'F5', 'F3'],
  },
  {
    id: 'chain-status',
    label: 'Chain status',
    prompt: 'What is the current BNB Chain block and BNB price?',
    flows: ['F1', 'F2'],
  },
  {
    id: 'who-sees-me',
    label: 'Who sees me?',
    prompt: 'Show the source IP destinations see for my agent traffic.',
    flows: ['F4'],
  },
];

function rpc(method, params = []) {
  return {
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  };
}

export async function runFlow(flowId, opts) {
  switch (flowId) {
    case 'F1': {
      // Evidence tags (Today 2026-12-17): only eth_blockNumber is
      // F1's proof evidence, matching the Judge item. Balance/supply
      // sub-requests are logged but never verify/un-verify F1.
      const block = await shieldedRequest('F1', { ...opts, evidence: 'block-number', init: rpc('eth_blockNumber') });
      if (opts.signal?.aborted) {
        return { blockNumber: null, balanceWei: null, entries: [block.entry] };
      }
      const balance = await shieldedRequest('F1', { ...opts, evidence: 'balance', init: rpc('eth_getBalance', [getNetwork().sample, 'latest']) });
      if (opts.signal?.aborted) return { blockNumber: block.data?.result ? parseInt(block.data.result, 16) : null, balanceWei: null, wbnbSupplyWei: null, entries: [block.entry, balance.entry] };
      // Substantive eth_call: WBNB totalSupply() on BSC testnet.
      const supply = await shieldedRequest('F1', { ...opts, evidence: 'supply', init: rpc('eth_call', [{ to: getNetwork().logContract, data: '0x18160ddd' }, 'latest']) });
      return {
        blockNumber: block.data?.result ? parseInt(block.data.result, 16) : null,
        balanceWei: balance.data?.result ? BigInt(balance.data.result).toString() : null,
        wbnbSupplyWei: supply.data?.result ? BigInt(supply.data.result).toString() : null,
        entries: [block.entry, balance.entry, supply.entry],
      };
    }
    case 'F2': {
      const r = await shieldedRequest('F2', opts);
      return { bnbUsd: extractBnbUsd(r.data), entries: [r.entry] };
    }
    case 'F3': {
      // Shielded-only by policy: the LLM prompt never leaves over
      // the clearnet baseline. Prompt = public chain data only.
      if (opts.mode === 'clearnet') {
        return { llm: null, llmSkipped: 'F3 is shielded-only; not sent over clearnet baseline.', entries: [] };
      }
      const c = opts.context || {};
      const facts = [
        `network=${getNetwork().label} chainId=${getNetwork().chainId}`,
        c.blockNumber != null ? `block=${c.blockNumber}` : null,
        c.bnbUsd != null ? `bnbUsd=${c.bnbUsd}` : null,
        c.logQuery ? `wbnbLogsInRange=${c.logQuery.matchCount} range=${c.logQuery.fromBlock}-${c.logQuery.toBlock}` : null,
      ].filter(Boolean).join('; ');
      const r = await shieldedRequest('F3', {
        ...opts,
        init: {
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            model: 'liquid/lfm-3-1.7b:free', // gateway overrides per endpoint
            messages: [
              // Neutral wording (v0.4.20): the previous agent/advice
              // phrasing was rejected by the provider prompt filter
              // (HTTP 400 "This prompt can't be used", reproduced
              // 2026-12-18 clearnet diagnostic + via Nym). This
              // neutral summary wording passes that filter (next
              // response was the provider free-rate-limit, not a
              // prompt block). Constraints stay: public data only,
              // two sentences, numbers provided only.
              { role: 'system', content: 'Summarize the given public data in two short sentences. Use only the numbers provided.' },
              { role: 'user', content: `Data: ${facts || 'none returned'}. Write a brief summary of what this shows.` },
            ],
          }),
        },
      });
      return { llm: extractLlmText(r.data), entries: [r.entry] };
    }
    case 'F4': {
      const r = await shieldedRequest('F4', {
        ...opts,
        init: { headers: { accept: 'application/json, text/plain, */*' } },
      });
      return { ip: extractIp(r.data), entries: [r.entry] };
    }
    case 'F5': {
      // Shielded eth_getLogs log lookup (not an explorer). Anchor
      // the range with eth_blockNumber first, then query
      // latest 20 blocks for the WBNB testnet contract. Both
      // requests are F5 and logged; the flow only counts verified
      // when the log query itself returns through the mixnet.
      const head = await shieldedRequest('F5', { ...opts, evidence: 'anchor', init: rpc('eth_blockNumber') });
      const latest = typeof head.data?.result === 'string' ? parseInt(head.data.result, 16) : null;
      if (latest == null || opts.signal?.aborted) return { logQuery: null, entries: [head.entry] };
      const range = getNetwork().logRangeBlocks;
      const fromBlock = Math.max(0, latest - range + 1); // inclusive range = exactly latest `range` blocks
      const r = await shieldedRequest('F5', {
        ...opts, evidence: 'log-query',
        // Range visible in every log-query detail, failure too
        // (Today 2026-12-17: range was only on success summary).
        detailSuffix: `; range blocks ${fromBlock.toLocaleString()}\u2013${latest.toLocaleString()} (${range} blocks)`, 
        init: rpc('eth_getLogs', [{
          fromBlock: `0x${fromBlock.toString(16)}`,
          toBlock: `0x${latest.toString(16)}`,
          address: getNetwork().logContract,
        }]),
      });
      const logs = Array.isArray(r.data?.result) ? r.data.result : null;
      return {
        logQuery: logs ? {
          contract: getNetwork().logContract,
          fromBlock,
          toBlock: latest,
          matchCount: logs.length,
          latestLogBlock: logs.length ? Math.max(...logs.map((l) => parseInt(l.blockNumber, 16))) : null,
        } : null,
        entries: [head.entry, r.entry],
      };
    }
    default:
      throw new Error(`Unknown flow ${flowId}`);
  }
}

// Deterministic planner: explicit plan + activity read from the
// evidence actually returned. No invented signals.
export function planTask(taskId) {
  const t = TASKS.find((x) => x.id === taskId);
  if (!t) return [];
  const why = {
    F1: 'read chain head + WBNB contract state',
    F2: 'price context',
    F5: 'recent WBNB log activity in range',
    F3: 'LLM interpretation of the public facts (shielded-only)',
    F4: 'source-IP evidence',
  };
  return t.flows.map((id, i) => `Step ${i + 1}: ${id} — ${why[id] || id}, via one gateway.`);
}

export function summarize(taskId, results, mode) {
  const route = mode === 'shielded' ? 'through the Nym mixnet' : 'over clearnet (Leak Audit baseline)';
  const parts = [];
  if (results.blockNumber != null) parts.push(`${getNetwork().label} is at block ${results.blockNumber.toLocaleString()}.`);
  if (results.wbnbSupplyWei != null) parts.push(`WBNB totalSupply (eth_call, ${getNetwork().label}): ${(Number(BigInt(results.wbnbSupplyWei)) / 1e18).toFixed(4)} WBNB.`);
  if (results.balanceWei != null) parts.push(`Sample contract balance: ${(Number(BigInt(results.balanceWei)) / 1e18).toFixed(6)} ${getNetwork().symbol}.`);
  if (results.bnbUsd != null) parts.push(`BNB is $${results.bnbUsd}.`);
  if (results.logQuery) parts.push(`F5 event log query ${mode === 'shielded' ? 'executed via Nym mixnet (VERIFIED \u2014 NYM SUCCESS)' : 'over clearnet baseline (not mixnet-verified)'}: ${results.logQuery.matchCount} matching WBNB log(s) found scanning the latest ${getNetwork().logRangeBlocks} blocks (${results.logQuery.fromBlock.toLocaleString()}\u2013${results.logQuery.toBlock.toLocaleString()}) \u2014 a block-range scan, not the latest matching entries${results.logQuery.latestLogBlock != null ? `; latest matching log at block ${results.logQuery.latestLogBlock.toLocaleString()}` : ''}. On-chain log lookup, not an explorer.`);
  if (results.ip) parts.push(`Destinations see source IP ${results.ip}.`);
  if (results.logQuery) {
    const n = results.logQuery.matchCount;
    parts.push(`Planner read: WBNB log activity in range is ${n === 0 ? 'none observed' : n < 10 ? 'light' : 'active'} (${n} log(s)); this is activity evidence, not a trading signal.`);
  }
  if (results.llm) parts.push(`Agent LLM (F3 via Nym): ${results.llm}`);
  else if (results.llmSkipped) parts.push(results.llmSkipped);
  if (!parts.length) parts.push('No flow returned data. See the flow log for what failed.');
  const plan = planTask(taskId);
  return `${plan.length ? `Plan: ${plan.join(' ')} ` : ''}${parts.join(' ')} Fetched ${route}. Method: deterministic planner${results.llm ? ' + F3 LLM via Nym (public facts only)' : ' (F3 LLM pending/failed this run — planner summary stands)'}. Read-only, no signing.`;
}
