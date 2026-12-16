// Deterministic baseline agent. LLM (F3) is an enhancement, never a
// dependency; when it is not configured the method label says so.

import { shieldedRequest } from './gateway.js';
import { SAMPLE_WALLET, LOG_CONTRACT, LOG_RANGE_BLOCKS, extractIp, extractBnbUsd } from './flows.js';

export const TASKS = [
  {
    id: 'wallet-summary',
    label: 'Wallet summary',
    prompt: 'Check the sample wallet: balance, BNB price, recent on-chain logs.',
    flows: ['F1', 'F2', 'F5'],
  },
  {
    id: 'chain-status',
    label: 'Chain status',
    prompt: 'What is the current BSC testnet block and BNB price?',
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
      const block = await shieldedRequest('F1', { ...opts, init: rpc('eth_blockNumber') });
      if (opts.signal?.aborted) {
        return { blockNumber: null, balanceWei: null, entries: [block.entry] };
      }
      const balance = await shieldedRequest('F1', { ...opts, init: rpc('eth_getBalance', [SAMPLE_WALLET, 'latest']) });
      if (opts.signal?.aborted) return { blockNumber: block.data?.result ? parseInt(block.data.result, 16) : null, balanceWei: null, wbnbSupplyWei: null, entries: [block.entry, balance.entry] };
      // Substantive eth_call: WBNB totalSupply() on BSC testnet.
      const supply = await shieldedRequest('F1', { ...opts, init: rpc('eth_call', [{ to: LOG_CONTRACT, data: '0x18160ddd' }, 'latest']) });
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
      const r = await shieldedRequest('F3', opts);
      return { llm: null, entries: [r.entry] };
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
      // [latest-100, latest] for the WBNB testnet contract. Both
      // requests are F5 and logged; the flow only counts verified
      // when the log query itself returns through the mixnet.
      const head = await shieldedRequest('F5', { ...opts, evidence: 'anchor', init: rpc('eth_blockNumber') });
      const latest = typeof head.data?.result === 'string' ? parseInt(head.data.result, 16) : null;
      if (latest == null || opts.signal?.aborted) return { logQuery: null, entries: [head.entry] };
      const fromBlock = Math.max(0, latest - LOG_RANGE_BLOCKS + 1); // inclusive range = exactly latest 100 blocks
      const r = await shieldedRequest('F5', {
        ...opts, evidence: 'log-query',
        init: rpc('eth_getLogs', [{
          fromBlock: `0x${fromBlock.toString(16)}`,
          toBlock: `0x${latest.toString(16)}`,
          address: LOG_CONTRACT,
        }]),
      });
      const logs = Array.isArray(r.data?.result) ? r.data.result : null;
      return {
        logQuery: logs ? {
          contract: LOG_CONTRACT,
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

export function summarize(taskId, results, mode) {
  const route = mode === 'shielded' ? 'through the Nym mixnet' : 'over clearnet (Leak Audit baseline)';
  const parts = [];
  if (results.blockNumber != null) parts.push(`BSC testnet is at block ${results.blockNumber.toLocaleString()}.`);
  if (results.wbnbSupplyWei != null) parts.push(`WBNB testnet totalSupply (eth_call): ${(Number(BigInt(results.wbnbSupplyWei)) / 1e18).toFixed(4)} WBNB.`);
  if (results.balanceWei != null) parts.push(`Sample contract balance: ${(Number(BigInt(results.balanceWei)) / 1e18).toFixed(6)} tBNB.`);
  if (results.bnbUsd != null) parts.push(`BNB is $${results.bnbUsd}.`);
  if (results.logQuery) parts.push(`F5 event log query ${mode === 'shielded' ? 'executed via Nym mixnet (VERIFIED \u2014 NYM SUCCESS)' : 'over clearnet baseline (not mixnet-verified)'}: ${results.logQuery.matchCount} matching WBNB log(s) found scanning the latest 100 blocks (${results.logQuery.fromBlock.toLocaleString()}\u2013${results.logQuery.toBlock.toLocaleString()}) \u2014 a block-range scan, not the latest 100 matching entries${results.logQuery.latestLogBlock != null ? `; latest matching log at block ${results.logQuery.latestLogBlock.toLocaleString()}` : ''}. On-chain log lookup, not an explorer.`);
  if (results.ip) parts.push(`Destinations see source IP ${results.ip}.`);
  if (!parts.length) parts.push('No flow returned data. See the flow log for what failed.');
  return `${parts.join(' ')} Fetched ${route}. Method: deterministic baseline (LLM flow F3 not configured in v0).`;
}
