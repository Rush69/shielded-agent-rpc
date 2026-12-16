// Deterministic baseline agent. LLM (F3) is an enhancement, never a
// dependency; when it is not configured the method label says so.

import { shieldedRequest } from './gateway.js';
import { SAMPLE_WALLET, extractIp, extractBnbUsd } from './flows.js';

export const TASKS = [
  {
    id: 'wallet-summary',
    label: 'Wallet summary',
    prompt: 'Check the sample wallet: balance, BNB price, recent activity.',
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
      const balance = await shieldedRequest('F1', { ...opts, init: rpc('eth_getBalance', [SAMPLE_WALLET, 'latest']) });
      return {
        blockNumber: block.data?.result ? parseInt(block.data.result, 16) : null,
        balanceWei: balance.data?.result ? BigInt(balance.data.result).toString() : null,
        entries: [block.entry, balance.entry],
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
      const r = await shieldedRequest('F5', opts);
      const txs = Array.isArray(r.data?.result) ? r.data.result.length : null;
      return { recentTxCount: txs, entries: [r.entry] };
    }
    default:
      throw new Error(`Unknown flow ${flowId}`);
  }
}

export function summarize(taskId, results, mode) {
  const route = mode === 'shielded' ? 'through the Nym mixnet' : 'over clearnet (Leak Audit baseline)';
  const parts = [];
  if (results.blockNumber != null) parts.push(`BSC testnet is at block ${results.blockNumber.toLocaleString()}.`);
  if (results.balanceWei != null) parts.push(`Sample wallet balance: ${(Number(BigInt(results.balanceWei)) / 1e18).toFixed(6)} tBNB.`);
  if (results.bnbUsd != null) parts.push(`BNB is $${results.bnbUsd}.`);
  if (results.recentTxCount != null) parts.push(`Explorer shows ${results.recentTxCount} recent transaction(s) for the sample wallet.`);
  if (results.ip) parts.push(`Destinations see source IP ${results.ip}.`);
  if (!parts.length) parts.push('No flow returned data. See the flow log for what failed.');
  return `${parts.join(' ')} Fetched ${route}. Method: deterministic baseline (LLM flow F3 not configured in v0).`;
}
