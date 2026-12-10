import { loadSuite, suiteDigest } from '../contract/suite.mjs';
import { captureController, captureRecord, inspectEmulator, limits, withControllers } from '../capture/qemu.mjs';
import { analyzeCycle } from '../trace/cycle.mjs';
import { compareCase, evidenceKeyFor, makeReport } from './decision.mjs';
import { prepareRoleAttribution } from './probe-bindings.mjs';

function abortIfRequested(signal) {
  if (signal?.aborted) throw signal.reason ?? new Error('assessment cancelled');
}

async function prepareAssessment(request) {
  const [suite, emulator, referenceRole, candidateRole] = await Promise.all([
    loadSuite(request.suitePath),
    inspectEmulator(),
    prepareRoleAttribution({
      role: 'reference',
      elfPath: request.referencePath,
      materialsPath: request.referenceProbesPath ?? null,
    }),
    prepareRoleAttribution({
      role: 'candidate',
      elfPath: request.candidatePath,
      materialsPath: request.candidateProbesPath ?? null,
    }),
  ]);
  abortIfRequested(request.signal);
  const limitSet = limits(request.limits);
  const controllers = {
    reference: referenceRole.description,
    candidate: candidateRole.description,
  };
  const probeBindings = {};
  if (referenceRole.record) probeBindings.reference = referenceRole.record;
  if (candidateRole.record) probeBindings.candidate = candidateRole.record;
  const identity = {
    suiteHash: suiteDigest(suite),
    controllers,
    emulator,
    limits: limitSet,
    probeBindings: Object.keys(probeBindings).length > 0 ? probeBindings : undefined,
  };
  const plan = {
    id: evidenceKeyFor(identity),
    suite,
    ...identity,
    attributionControllers: {
      reference: referenceRole.analysisController,
      candidate: candidateRole.analysisController,
    },
    materialFiles: {
      reference: referenceRole.materialBytes ? { bytes: referenceRole.materialBytes } : null,
      candidate: candidateRole.materialBytes ? { bytes: candidateRole.materialBytes } : null,
    },
  };
  return {
    plan,
    binaries: { reference: referenceRole.bytes, candidate: candidateRole.bytes },
  };
}

async function captureSide(context, role, item, index) {
  abortIfRequested(context.signal);
  const captured = await captureController(context.paths[role], item.reading, {
    cwd: context.cwd,
    limits: context.plan.limits,
    signal: context.signal,
  });
  abortIfRequested(context.signal);
  const analysis = analyzeCycle(context.plan.attributionControllers[role], captured);
  const traceFile = await context.publication.trace(index, role, captured.trace);
  return {
    traceFile,
    capture: captureRecord(captured, context.plan.emulator),
    analysis,
  };
}

async function assessCases(context) {
  const results = [];
  for (const [index, item] of context.plan.suite.cases.entries()) {
    const reference = await captureSide(context, 'reference', item, index);
    const candidate = await captureSide(context, 'candidate', item, index);
    const compared = compareCase(item, reference.analysis, candidate.analysis);
    results.push({ ...compared, reference, candidate });
  }
  return results;
}

export async function assess(request) {
  const { plan, binaries } = await prepareAssessment(request);
  const existing = await request.archive.existing(plan.id);
  if (existing) return { outcome: 'reused', report: existing.report };
  const publication = await request.archive.begin(plan.id);
  try {
    await publication.controller('reference', binaries.reference);
    await publication.controller('candidate', binaries.candidate);
    if (plan.materialFiles.reference) {
      await publication.probeMaterials('reference', plan.materialFiles.reference.bytes);
    }
    if (plan.materialFiles.candidate) {
      await publication.probeMaterials('candidate', plan.materialFiles.candidate.bytes);
    }
    const cases = await withControllers(binaries, (paths, cwd) => assessCases({
      plan, publication, paths, cwd, signal: request.signal,
    }));
    abortIfRequested(request.signal);
    return await publication.commit(makeReport(plan, cases, new Date().toISOString()));
  } finally {
    await publication.discard();
  }
}
