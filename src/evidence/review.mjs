import { join } from 'node:path';
import { captureRecord } from '../capture/qemu.mjs';
import { decodeJson, readBounded, sha256 } from '../contract/suite.mjs';
import { inspectElfIdentity } from '../elf/controller.mjs';
import { bindProbeMaterials, maxMaterialsBytes, normalizeProbeMaterials } from '../elf/probe-materials.mjs';
import { analyzeCycle } from '../trace/cycle.mjs';
import { compareCase } from '../release/decision.mjs';
import { ArchiveError } from './archive.mjs';

function equal(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function predicate(flag, message) {
  if (!flag) throw new ArchiveError('integrity', message);
}

// Fields produced by the baseline analyzer. Dossiers archived before the
// coverage extension only carry these; replay must still reproduce them.
const legacyAnalysisKeys = [
  'state', 'phase', 'route', 'committed', 'closed', 'output', 'path', 'cues',
  'instructionCount', 'cycleInstructionCount', 'unknownLines', 'issues', 'issueCounts',
];

function analysisEqual(stored, recomputed) {
  for (const key of legacyAnalysisKeys) {
    if (!equal(stored[key], recomputed[key])) return false;
  }
  if (Object.hasOwn(stored, 'attribution')) {
    if (!equal(stored.attribution, recomputed.attribution)) return false;
    if (!equal(stored.mapCoverage, recomputed.mapCoverage)) return false;
    if (stored.completeMap !== recomputed.completeMap) return false;
    if (!equal(stored.probeSource, recomputed.probeSource)) return false;
  }
  return true;
}

function stageEvidence(analysis) {
  if (!analysis.attribution) return null;
  const stages = {};
  for (const [stage, entry] of Object.entries(analysis.attribution)) {
    stages[stage] = {
      status: entry.status,
      coverage: entry.coverage,
      ...(entry.value ? { value: entry.value } : {}),
      ...(entry.reason ? { reason: entry.reason } : {}),
    };
  }
  return stages;
}

// Rebuild the analyzer map for a role using only the archived case file:
// symbol-bearing ELFs supply their own probes; stripped ELFs require the
// archived probe materials, which are re-bound to the archived ELF.
export async function resolveAnalysisController(directory, report, role) {
  const description = report.controllers[role];
  const record = report.probeBindings?.[role];

  if (description.stripped !== true) {
    return {
      controller: description,
      chain: { source: 'elf-symbols', status: 'matched', buildId: description.buildId },
    };
  }

  predicate(record && typeof record === 'object',
    role + ' stripped controller has no archived probe binding record');

  if (record.materialFile) {
    const materialPath = join(directory, record.materialFile);
    const materialBytes = await readBounded(materialPath, maxMaterialsBytes);
    predicate(sha256(materialBytes) === record.materialSha256,
      role + ' probe materials changed during review');
    const materials = normalizeProbeMaterials(
      decodeJson(materialBytes, record.materialFile), { at: record.materialFile });
    const elfBytes = await readBounded(join(directory, role + '.elf'), description.length);
    const identity = inspectElfIdentity(elfBytes);
    const binding = bindProbeMaterials(materials, identity, elfBytes);
    predicate(binding.status === record.binding.status,
      role + ' probe binding status changed during review');
    predicate(binding.mapSha256 === record.binding.mapSha256,
      role + ' probe map changed during review');
    predicate(binding.actual.buildId === record.binding.actual?.buildId,
      role + ' probe component identity changed during review');
    if (binding.status === 'matched') {
      return {
        controller: {
          ...description,
          probes: materials.probes,
          probeSource: {
            kind: 'external',
            status: 'matched',
            matchBasis: binding.matchBasis,
            mapSha256: binding.mapSha256,
            materialSha256: record.materialSha256,
          },
        },
        chain: { source: 'external-materials', materialFile: record.materialFile, ...binding },
      };
    }
    return {
      controller: {
        ...description,
        probes: [],
        probeSource: {
          kind: 'external',
          status: binding.status,
          reasons: binding.reasons,
          declaredBuildId: binding.declared.buildId,
          actualBuildId: binding.actual.buildId,
        },
      },
      chain: { source: 'external-materials', materialFile: record.materialFile, ...binding },
    };
  }

  predicate(record.binding?.status === 'missing',
    role + ' probe binding without materials is not marked missing');
  return {
    controller: { ...description, probes: [], probeSource: { kind: 'external', status: 'missing' } },
    chain: { source: 'external-materials', status: 'missing' },
  };
}

async function reconstruct(directory, report, side, role, attribution) {
  const trace = await readBounded(join(directory, side.traceFile), report.limits.traceBytes);
  const captured = { ...side.capture, trace };
  predicate(captured.traceSha256 === sha256(trace), role + ' trace changed during review');
  const analysis = analyzeCycle(attribution.controller, captured);
  return {
    capture: captureRecord(captured, report.emulator),
    analysis,
  };
}

export async function review(archive, id) {
  const { report, controllers, traces, probeChain } = await archive.read(id, { full: true });
  const directory = archive.path(id);
  const referenceAttribution = await resolveAnalysisController(directory, report, 'reference');
  const candidateAttribution = await resolveAnalysisController(directory, report, 'candidate');
  const results = [];
  for (const [index, item] of report.cases.entries()) {
    const reference = await reconstruct(directory, report, item.reference, 'reference', referenceAttribution);
    const candidate = await reconstruct(directory, report, item.candidate, 'candidate', candidateAttribution);
    predicate(analysisEqual(item.reference.analysis, reference.analysis),
      'reference path changed on replay: ' + item.id);
    predicate(analysisEqual(item.candidate.analysis, candidate.analysis),
      'candidate path changed on replay: ' + item.id);
    predicate(equal(reference.capture, item.reference.capture), 'reference capture identity mismatch: ' + item.id);
    predicate(equal(candidate.capture, item.candidate.capture), 'candidate capture identity mismatch: ' + item.id);
    const comparison = compareCase(report.suite.cases[index], reference.analysis, candidate.analysis);
    predicate(comparison.id === item.id && comparison.decision === item.decision &&
      comparison.pathChanged === item.pathChanged && equal(comparison.reasons, item.reasons),
      'comparison changed on replay: ' + item.id);
    results.push({
      id: item.id,
      disposition: comparison.decision,
      referenceInstructions: reference.analysis.cycleInstructionCount,
      candidateInstructions: candidate.analysis.cycleInstructionCount,
      referenceStages: stageEvidence(reference.analysis),
      candidateStages: stageEvidence(candidate.analysis),
    });
  }
  return {
    id,
    status: 'verified',
    controllers,
    traces,
    probeChain: probeChain ?? [],
    probeCorrespondence: {
      reference: referenceAttribution.chain,
      candidate: candidateAttribution.chain,
    },
    results,
  };
}
