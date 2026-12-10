import assert from 'node:assert/strict';
import { once } from 'node:events';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { performance } from 'node:perf_hooks';
import { Archive } from '../src/evidence/archive.mjs';
import { review } from '../src/evidence/review.mjs';
import { evidenceServer } from '../src/http/evidence.mjs';
import { inspectElf } from '../src/elf/controller.mjs';
import { materialDocumentBytes, normalizeProbeMaterials } from '../src/elf/probe-materials.mjs';

const root = await mkdtemp(join(tmpdir(), 'sortline-acceptance-'));
const archive = new Archive(join(root, 'evidence'));
const maxMilliseconds = 30000;
const maxRssKiB = 256 * 1024;

function cli(args, expectedCode) {
  const result = spawnSync(process.execPath, ['src/cli.mjs', ...args], {
    encoding: 'utf8',
    timeout: maxMilliseconds,
    maxBuffer: 2 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  assert.equal(result.status, expectedCode, result.stderr || result.stdout);
  return JSON.parse(result.stdout);
}

function run(candidate, disposition, extra = []) {
  return cli([
    'assess', '--suite', 'fixtures/intake.json', '--reference', 'build/reference.elf',
    '--candidate', 'build/' + candidate + '.elf', '--store', archive.root, ...extra,
  ], disposition);
}

async function verifyEndpoints(blockedId) {
  const server = evidenceServer(archive);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const endpoint = 'http://127.0.0.1:' + server.address().port;
  try {
    const response = await fetch(endpoint + '/reports/' + blockedId);
    assert.equal(response.status, 200);
    const report = await response.json();
    const changed = report.cases.find(({ id }) => id === 'reflective');
    assert.equal(changed.candidate.observedRoute, 'optical');
    assert.equal(changed.reference.observedRoute, 'optical');
    assert.ok(changed.candidate.buildPath.includes('uncertain'));
    assert.ok(changed.reference.buildPath.includes('valid'));
    assert.equal(report.summary.decision, 'blocked');
    const verification = await fetch(endpoint + '/reports/' + blockedId + '/verify');
    assert.equal(verification.status, 200);
    const decoded = await verification.json();
    assert.equal(decoded.traces.length, 10);
    assert.equal(decoded.controllers.length, 2);
    return { observedRoute: changed.candidate.observedRoute, pathChanged: changed.pathChanged };
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

try {
  const started = performance.now();
  const signals = cli(['doctor'], 0);
  assert.equal(signals.node, '22.23.4');
  const clean = run('reference', 0);
  const blocked = run('rollout', 3);
  const interrupted = run('interrupted', 4);
  const bounded = run('rollout', 4, ['--trace-bytes', '128']);
  const repeated = run('rollout', 3);
  assert.equal(clean.counts.approved, 5);
  assert.deepEqual(blocked.affected, ['reflective']);
  assert.deepEqual(interrupted.affected, ['reflective']);
  assert.equal(bounded.counts.inconclusive, 5);
  assert.equal(repeated.outcome, 'reused');
  assert.equal(repeated.id, blocked.id);
  const stopped = await archive.read(interrupted.id);
  assert.equal(stopped.cases[1].candidate.capture.exitCode, 71);
  const clipped = await archive.read(bounded.id);
  assert.ok(clipped.cases.every(({ candidate }) => candidate.capture.traceBytes === 128));
  const endpoint = await verifyEndpoints(blocked.id);
  const delta = cli(['compare', '--before', blocked.id, '--after', clean.id, '--store', archive.root], 0);
  assert.equal(delta.counts.cleared, 1);

  // --- Case 002: stripped streamlined release with separately delivered probes ---
  // The stripped artifact is the same rollout build: its optical station output
  // is unchanged, but the reflective case actually takes the uncertain branch.
  const probeMatched = run('streamline', 3, ['--candidate-probes', 'build/streamline.probes.json']);
  assert.equal(probeMatched.decision, 'blocked');
  assert.deepEqual(probeMatched.counts, { approved: 4, inconclusive: 0, blocked: 1 });
  assert.deepEqual(probeMatched.affected, ['reflective']);
  const probeMatchedReport = await archive.read(probeMatched.id);
  assert.equal(probeMatchedReport.controllers.candidate.stripped, true);
  assert.equal(probeMatchedReport.probeBindings.candidate.binding.status, 'matched');
  assert.equal(
    probeMatchedReport.probeBindings.candidate.binding.actual.buildId,
    probeMatchedReport.controllers.candidate.buildId,
  );
  const probeReflective = probeMatchedReport.cases[1].candidate.analysis;
  assert.equal(probeReflective.output, 'optical');
  assert.equal(probeReflective.route, 'optical');
  assert.equal(probeReflective.phase, 'uncertain');
  assert.equal(probeReflective.attribution.phase.status, 'observed');
  const probeVerified = await review(archive, probeMatched.id);
  assert.equal(probeVerified.status, 'verified');
  assert.equal(probeVerified.probeCorrespondence.candidate.status, 'matched');
  assert.equal(probeVerified.results[1].disposition, 'blocked');
  assert.equal(probeVerified.results[1].candidateStages.phase.value, 'uncertain');

  // Missing external materials: normal station output is still evidence, but the
  // stripped candidate cannot be attributed and release cannot be completed.
  const probeMissing = run('streamline', 4);
  assert.equal(probeMissing.decision, 'inconclusive');
  assert.equal(probeMissing.counts.inconclusive, 5);
  const probeMissingReport = await archive.read(probeMissing.id);
  assert.equal(probeMissingReport.probeBindings.candidate.binding.status, 'missing');
  assert.equal(probeMissingReport.cases[1].candidate.analysis.output, 'optical');
  assert.equal(probeMissingReport.cases[1].candidate.analysis.route, null);
  assert.ok(probeMissingReport.cases.every(({ candidate }) =>
    Object.values(candidate.analysis.attribution).every((stage) => stage.status === 'unattributed')));

  // Previous build's materials share station names but not the Build ID.
  const probeWrong = run('streamline', 4, ['--candidate-probes', 'build/previous.probes.json']);
  assert.equal(probeWrong.decision, 'inconclusive');
  const probeWrongReport = await archive.read(probeWrong.id);
  assert.equal(probeWrongReport.probeBindings.candidate.binding.status, 'mismatch');
  assert.deepEqual(probeWrongReport.probeBindings.candidate.binding.reasons, ['build-id-mismatch']);
  assert.equal(
    probeWrongReport.probeBindings.candidate.binding.declared.buildId,
    probeMatchedReport.controllers.reference.buildId,
  );

  // Partial coverage on one short case: the uncovered phase is unprovable while
  // the covered optical route is observed; the dossier still replays offline.
  const partialSuitePath = join(root, 'reflective-partial.json');
  const intake = JSON.parse(await readFile('fixtures/intake.json', 'utf8'));
  await writeFile(partialSuitePath, JSON.stringify({
    ...intake,
    cases: [intake.cases.find(({ id }) => id === 'reflective')],
  }));
  const rolloutDescription = inspectElf(await readFile('build/rollout.elf'));
  const partialMaterials = normalizeProbeMaterials({
    ...rolloutDescription,
    sourceName: 'acceptance partial map without phase probes',
    probes: rolloutDescription.probes.filter((probe) =>
      !['valid_scan', 'uncertain_scan'].includes(probe.name)),
  });
  const partialMaterialsPath = join(root, 'no-phase.probes.json');
  await writeFile(partialMaterialsPath, materialDocumentBytes(partialMaterials));
  const partial = cli([
    'assess', '--suite', partialSuitePath, '--reference', 'build/reference.elf',
    '--candidate', 'build/streamline.elf', '--candidate-probes', partialMaterialsPath,
    '--store', archive.root,
  ], 4);
  assert.equal(partial.counts.inconclusive, 1);
  const partialReport = await archive.read(partial.id);
  const partialAnalysis = partialReport.cases[0].candidate.analysis;
  assert.equal(partialAnalysis.attribution.phase.status, 'unattributed');
  assert.equal(partialAnalysis.attribution.route.status, 'observed');
  await review(archive, partial.id);

  const observedMilliseconds = Math.round(performance.now() - started);
  const rssKiB = process.resourceUsage().maxRSS;
  assert.ok(observedMilliseconds < maxMilliseconds, 'acceptance scenarios exceeded time budget');
  assert.ok(rssKiB < maxRssKiB, 'review process exceeded RSS budget');
  console.log(JSON.stringify({
    toolchain: signals,
    baseline: clean.decision,
    sameOutputDifferentPath: endpoint,
    candidate: blocked.decision,
    earlyExit: interrupted.decision,
    truncated: bounded.decision,
    recovered: delta.counts.cleared,
    comparisonId: blocked.id,
    strippedMatched: { decision: probeMatched.decision, affected: probeMatched.affected, binding: probeMatchedReport.probeBindings.candidate.binding.status },
    strippedMissing: probeMissing.decision,
    strippedMismatch: { decision: probeWrong.decision, reasons: probeWrongReport.probeBindings.candidate.binding.reasons },
    partialCoverage: { decision: partial.decision, phase: partialAnalysis.attribution.phase.status, route: partialAnalysis.attribution.route.status },
    probeComparisonId: probeMatched.id,
    elapsedMilliseconds: observedMilliseconds,
    reviewProcessPeakRssKiB: rssKiB,
  }));
} finally {
  await rm(root, { recursive: true, force: true });
}

