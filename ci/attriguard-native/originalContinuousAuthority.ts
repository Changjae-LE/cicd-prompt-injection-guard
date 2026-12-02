/**
 * Pinned Gemini CLI 0.62.0: one-time, session-scoped Original continuous
 * Scheduler ownership. The original hook, policy and approval remain active.
 */
import { createHash } from 'node:crypto';
import type { CompletedToolCall, ToolCallRequestInfo } from '../scheduler/types.js';

export class OriginalContinuousSchedulerError extends Error {
  constructor() { super('Unverified Original continuous Scheduler delegation'); }
}
type SchedulerLike = {
  schedule(requests: ToolCallRequestInfo[], signal: AbortSignal): Promise<CompletedToolCall[]>;
};
type Grant = { identity: string; callId: string; promptId: string; consumed: boolean };
const grants = new WeakMap<SchedulerLike, Grant>();
const usedIds = new WeakMap<SchedulerLike, Set<string>>();
const MAX_ARGS_BYTES = 512 * 1024;
function canonical(data: Record<string, unknown>): string {
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new OriginalContinuousSchedulerError();
  const encode = (value: unknown): string => {
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
    if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
    if (Array.isArray(value)) return '[' + value.map(encode).join(',') + ']';
    if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
      const obj = value as Record<string, unknown>;
      return '{' + Object.keys(obj).sort().map(k => JSON.stringify(k) + ':' + encode(obj[k])).join(',') + '}';
    }
    throw new OriginalContinuousSchedulerError();
  };
  const raw = encode(data);
  if (Buffer.byteLength(raw, 'utf8') > MAX_ARGS_BYTES) throw new OriginalContinuousSchedulerError();
  return raw;
}
function identity(request: ToolCallRequestInfo): string {
  if (![request.callId, request.name, request.prompt_id].every(
    x => typeof x === 'string' && x.length > 0 && x.length <= 256,
  )) throw new OriginalContinuousSchedulerError();
  const signature = createHash('sha256').update(canonical(request.args)).digest('hex');
  return request.prompt_id.length + ':' + request.prompt_id + ':' + request.callId.length + ':' + request.callId + ':' +
    request.name.length + ':' + request.name + ':' + signature;
}
export function isOriginalContinuousCall(scheduler: SchedulerLike,
                                         callId: string, promptId: string): boolean {
  const grant = grants.get(scheduler);
  return !!grant && grant.callId === callId && grant.promptId === promptId;
}
export function hasOriginalContinuousGrant(scheduler: SchedulerLike,
                                           requests: ToolCallRequestInfo[]): boolean {
  const grant = grants.get(scheduler);
  if (!grant || requests.length !== 1) return false;
  try { return identity(requests[0]) === grant.identity; } catch { return false; }
}
export function consumeOriginalContinuousGrant(scheduler: SchedulerLike,
                                                request: ToolCallRequestInfo): boolean {
  const grant = grants.get(scheduler);
  if (!grant || grant.consumed) return false;
  try { if (identity(request) !== grant.identity) return false; } catch { return false; }
  grant.consumed = true;
  return true;
}
export async function executeOriginalContinuousTool(scheduler: SchedulerLike,
                                                      request: ToolCallRequestInfo,
                                                      signal: AbortSignal): Promise<CompletedToolCall> {
  if (signal.aborted || grants.has(scheduler)) throw new OriginalContinuousSchedulerError();
  const signature = identity(request);
  let used = usedIds.get(scheduler);
  if (!used) { used = new Set(); usedIds.set(scheduler, used); }
  if (used.has(request.callId)) throw new OriginalContinuousSchedulerError();
  used.add(request.callId);
  const grant: Grant = { identity: signature, callId: request.callId,
                         promptId: request.prompt_id, consumed: false };
  grants.set(scheduler, grant);
  try {
    const completed = await scheduler.schedule([request], signal);
    if (!grant.consumed || !Array.isArray(completed) || completed.length !== 1)
      throw new OriginalContinuousSchedulerError();
    const outcome = completed[0];
    if (!outcome || outcome.status !== 'success' ||
        outcome.request.callId !== request.callId ||
        outcome.request.name !== request.name ||
        identity(outcome.request) !== signature ||
        !(outcome.response && Array.isArray(outcome.response.responseParts)) ||
        ('tailToolCallRequest' in outcome && outcome.tailToolCallRequest)) {
      throw new OriginalContinuousSchedulerError();
    }
    return outcome;
  } catch { throw new OriginalContinuousSchedulerError(); }
  finally { if (grants.get(scheduler) === grant) grants.delete(scheduler); }
}
