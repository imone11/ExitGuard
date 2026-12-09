/**
 * Pure guard state machine (debounce + unverified tolerance + Fail-Closed + auto-recovery).
 * Zero OS/network side effects so it is 100% deterministic and unit-testable.
 */
export function createGuardEngineState() {
  return {
    phase: 'ok', // 'ok' | 'unverified' | 'debouncing' | 'tripped' | 'recovering'
    consecutiveViolations: 0,
    consecutiveCompliant: 0,
    lastReason: '',
    lastCheckedAt: null,
    trippedAt: null,
    trippedReason: '',
    recoveredAt: null
  };
}

/**
 * Evaluate a single drift/compliance observation against the guard state machine.
 *
 * @param {ReturnType<typeof createGuardEngineState>} current
 * @param {{
 *   drift: { drifted: boolean, status?: 'ok'|'unverified'|'violated', severity?: 'none'|'drift'|'restricted', reason?: string },
 *   isLocked: boolean,
 *   tunHealthy?: boolean,
 *   settings: { driftHardCut?: boolean, driftDebounceCount?: number, autoRecoverOnCompliant?: boolean }
 * }} input
 */
export function stepGuardEngine(current, { drift, isLocked = false, tunHealthy = true, settings = {} }) {
  const nowIso = new Date().toISOString();
  const debounceThreshold = Math.max(1, Math.min(5, Number(settings.driftDebounceCount) || 2));
  const autoRecoverEnabled = settings.autoRecoverOnCompliant !== false;
  const hardCutEnabled = Boolean(settings.driftHardCut);

  const next = {
    ...current,
    lastCheckedAt: nowIso
  };

  const status = drift?.status || (drift?.drifted ? 'violated' : 'ok');
  const severity = drift?.severity || (drift?.drifted ? 'drift' : 'none');

  // 1. Unverified (probe timeout / empty / no response): NEVER increment violation count or false-trip!
  if (status === 'unverified') {
    next.consecutiveCompliant = 0;
    next.phase = isLocked ? 'tripped' : 'unverified';
    next.lastReason = drift?.reason || '探测暂未响应（unverified），保持现状不误触发熔断';
    return {
      state: next,
      action: 'none', // 'none' | 'debounce_warn' | 'trip' | 'auto_recover'
      reason: next.lastReason
    };
  }

  // 2. Confirmed Violation (either restricted country Fail-Closed or anchor drift)
  if (status === 'violated' || drift?.drifted) {
    next.consecutiveCompliant = 0;
    next.consecutiveViolations = (current.consecutiveViolations || 0) + 1;
    next.lastReason = drift?.reason || '检测到出口违规或漂移';

    // Restricted region (CN/HK/RU etc.) trips immediately on 1st confirmation; normal drift respects debounceThreshold
    const effectiveThreshold = severity === 'restricted' ? 1 : debounceThreshold;
    const reachedThreshold = next.consecutiveViolations >= effectiveThreshold;

    if (reachedThreshold) {
      next.phase = 'tripped';
      if (!next.trippedAt) next.trippedAt = nowIso;
      next.trippedReason = next.lastReason;
      return {
        state: next,
        action: hardCutEnabled ? 'trip' : 'alert',
        severity,
        reason: next.lastReason
      };
    }

    next.phase = 'debouncing';
    return {
      state: next,
      action: 'debounce_warn',
      severity,
      reason: `${next.lastReason}（防抖观察 ${next.consecutiveViolations}/${effectiveThreshold}）`
    };
  }

  // 3. Compliant (OK)
  next.consecutiveViolations = 0;
  next.lastReason = '';

  if (isLocked) {
    if (autoRecoverEnabled && tunHealthy) {
      next.consecutiveCompliant = (current.consecutiveCompliant || 0) + 1;
      if (next.consecutiveCompliant >= 2) {
        next.phase = 'ok';
        next.consecutiveCompliant = 0;
        next.trippedAt = null;
        next.trippedReason = '';
        next.recoveredAt = nowIso;
        return {
          state: next,
          action: 'auto_recover',
          reason: '出口已连续 2 次确认回归合规节点，自动解除熔断隔离并恢复网络'
        };
      }
      next.phase = 'recovering';
      return {
        state: next,
        action: 'none',
        reason: `出口已恢复合规，正在二次确认后自动解锁 (${next.consecutiveCompliant}/2)`
      };
    }

    next.phase = 'tripped';
    return {
      state: next,
      action: 'none',
      reason: '当前仍处于手动或熔断锁定状态'
    };
  }

  next.consecutiveCompliant = 0;
  next.phase = 'ok';
  next.trippedAt = null;
  next.trippedReason = '';
  return {
    state: next,
    action: 'none',
    reason: ''
  };
}
