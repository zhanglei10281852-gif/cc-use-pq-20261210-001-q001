import { sha256 } from '../contract/suite.mjs';
import { cycleStages } from '../contract/probes.mjs';

export const decisionSchema = 1;
const severity = Object.freeze(['approved', 'inconclusive', 'blocked']);
const roles = Object.freeze(['reference', 'candidate']);

function note(side, code, expected = null, observed = null) {
  return { side, code, expected, observed };
}

function isCoverageReason(reason) {
  return reason.code === 'probe-coverage-gap' ||
    reason.code === 'stage-not-traversed' ||
    reason.code === 'probe-materials-missing' ||
    reason.code === 'probe-materials-mismatch' ||
    reason.code === 'probe-identity-unverified';
}

// Evaluate one side against the contract. `verified` means the captured cycle
// itself is structurally sound; contract value mismatches are reported
// separately so a proven wrong route still blocks while an unprovable stage
// only makes the release inconclusive.
function sideCriteria(side, trace, contract) {
  if (trace.state !== 'verified') {
    return {
      verified: false,
      fullyAttributed: false,
      mismatches: [],
      reasons: [
        note(side, 'unverified-observation', 'verified cycle', trace.issueCounts),
      ],
      coverageGaps: [],
    };
  }
  const mismatches = [];
  const reasons = [];
  const coverageGaps = [];

  const source = trace.probeSource ?? { kind: 'elf-symbols' };
  if (source.kind === 'external' && source.status !== 'matched') {
    const code = source.status === 'mismatch'
      ? 'probe-materials-mismatch'
      : source.status === 'unverified'
        ? 'probe-identity-unverified'
        : 'probe-materials-missing';
    reasons.push(note(side, code, 'identity-matched probe materials', {
      status: source.status,
      reasons: source.reasons ?? [],
      declaredBuildId: source.declaredBuildId ?? null,
      actualBuildId: source.actualBuildId ?? null,
    }));
    return { verified: false, fullyAttributed: false, mismatches: [], reasons, coverageGaps: [] };
  }

  for (const stage of ['phase', 'route']) {
    const expected = contract[stage];
    const entry = trace.attribution?.[stage];
    if (!entry) {
      if (trace[stage] !== expected) {
        mismatches.push(note(side, stage, expected, trace[stage]));
      }
      continue;
    }
    if (entry.status === 'observed') {
      const observed = entry.value ?? trace[stage];
      if (observed !== expected) {
        mismatches.push(note(side, stage, expected, observed));
      }
    } else if (entry.status === 'not-traversed') {
      coverageGaps.push({ stage, status: entry.status, coverage: entry.coverage });
      reasons.push(note(side, 'stage-not-traversed', expected, null));
    } else {
      coverageGaps.push({
        stage,
        status: entry.status,
        coverage: entry.coverage,
        reason: entry.reason ?? 'probe-coverage',
      });
      reasons.push(note(side, 'probe-coverage-gap', stage, {
        coverage: entry.coverage,
        coveredProbes: entry.coveredProbes,
        totalProbes: entry.totalProbes,
        reason: entry.reason ?? 'probe-coverage',
      }));
    }
  }

  const fullyAttributed = cycleStages.every(
    (stage) => trace.attribution?.[stage]?.status === 'observed',
  );
  return { verified: true, fullyAttributed, mismatches, reasons, coverageGaps };
}

export function compareCase(casePlan, reference, candidate) {
  const contract = casePlan.expect;
  const control = sideCriteria('reference', reference, contract);
  const rollout = sideCriteria('candidate', candidate, contract);
  const reasons = [...control.reasons, ...control.mismatches, ...rollout.reasons, ...rollout.mismatches];
  const coverageEvidenceGap = [...control.reasons, ...rollout.reasons].some(isCoverageReason);

  let pathChanged = null;
  if (control.verified && rollout.verified && control.fullyAttributed && rollout.fullyAttributed) {
    pathChanged = reference.path.length !== candidate.path.length ||
      reference.path.some((event, index) => event !== candidate.path[index]);
    if (pathChanged && contract.requireSamePath) {
      reasons.push(note('comparison', 'path-changed', reference.path, candidate.path));
    }
  }

  let decision = 'approved';
  if (rollout.mismatches.length > 0 ||
    (control.mismatches.length === 0 && pathChanged && contract.requireSamePath)) {
    decision = 'blocked';
  } else if (!control.verified || !rollout.verified ||
    control.mismatches.length > 0 || coverageEvidenceGap) {
    decision = 'inconclusive';
  }
  return { id: casePlan.id, decision, pathChanged, reasons };
}

export function summarizeCases(comparisons) {
  if (comparisons.length === 0) throw new Error('cannot summarize an empty suite');
  const counts = { approved: 0, inconclusive: 0, blocked: 0 };
  const affected = [];
  const observedRoutes = new Map();
  for (const item of comparisons) {
    if (!Object.hasOwn(counts, item.decision)) throw new Error('unknown decision ' + item.decision);
    counts[item.decision] += 1;
    if (item.decision !== 'approved') affected.push(item.id);
    if (item.candidate.analysis.state === 'verified') {
      const route = item.candidate.analysis.route;
      if (route !== null) observedRoutes.set(route, (observedRoutes.get(route) ?? 0) + 1);
    }
  }
  return {
    decision: [...severity].reverse().find((value) => counts[value] > 0),
    total: comparisons.length,
    counts,
    affected,
    observedRoutes: Object.fromEntries([...observedRoutes].sort(([a], [b]) => a.localeCompare(b))),
  };
}

// The evidence identity binds suite, the exact run ELF bytes for each role,
// emulator and capture limits. External probe materials add a discriminator
// only when they participate, so dossiers from the symbol-only baseline keep
// their original identity.
export function evidenceKey({ suiteHash, reference, candidate, emulator, limits, probeAttribution }) {
  const identity = {
    decisionSchema,
    suiteHash,
    reference: reference.sha256,
    candidate: candidate.sha256,
    emulator,
    limits,
  };
  if (probeAttribution !== undefined) identity.probeAttribution = probeAttribution;
  return sha256(JSON.stringify(identity));
}

export function probeAttributionDiscriminator(probeBindings) {
  if (!probeBindings || typeof probeBindings !== 'object') return undefined;
  const out = {};
  for (const role of roles) {
    const record = probeBindings[role];
    if (!record) continue;
    const binding = record.binding ?? {};
    out[role] = {
      status: binding.status ?? null,
      mapSha256: binding.mapSha256 ?? null,
      materialSha256: record.materialSha256 ?? null,
      materialFile: record.materialFile ?? null,
    };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

export function evidenceKeyFor({ suiteHash, controllers, emulator, limits, probeBindings }) {
  return evidenceKey({
    suiteHash,
    reference: controllers.reference,
    candidate: controllers.candidate,
    emulator,
    limits,
    probeAttribution: probeAttributionDiscriminator(probeBindings),
  });
}

export function reportEvidenceKey(report) {
  return evidenceKeyFor({
    suiteHash: report.suiteHash,
    controllers: report.controllers,
    emulator: report.emulator,
    limits: report.limits,
    probeBindings: report.probeBindings,
  });
}

export function makeReport(plan, cases, createdAt) {
  const summary = summarizeCases(cases);
  const controllers = plan.controllers ?? { reference: plan.reference, candidate: plan.candidate };
  const report = {
    schema: decisionSchema,
    id: plan.id,
    createdAt,
    suite: plan.suite,
    suiteHash: plan.suiteHash,
    emulator: plan.emulator,
    limits: plan.limits,
    controllers,
    summary,
    cases,
  };
  if (plan.probeBindings && typeof plan.probeBindings === 'object' &&
    Object.keys(plan.probeBindings).length > 0) {
    report.probeBindings = plan.probeBindings;
  }
  return report;
}
