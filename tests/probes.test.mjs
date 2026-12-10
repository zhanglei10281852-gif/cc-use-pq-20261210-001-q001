import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Archive } from '../src/evidence/archive.mjs';
import { assess } from '../src/release/assess.mjs';
import { review } from '../src/evidence/review.mjs';
import { inspectElf, inspectElfIdentity } from '../src/elf/controller.mjs';
import {
  bindProbeMaterials,
  materialDocumentBytes,
  normalizeProbeMaterials,
} from '../src/elf/probe-materials.mjs';

const suiteFixture = 'fixtures/intake.json';
const referenceElf = 'build/reference.elf';
const rolloutElf = 'build/rollout.elf';
const interruptedElf = 'build/interrupted.elf';
const streamlineElf = 'build/streamline.elf';
const streamlineMaterials = 'build/streamline.probes.json';
const previousMaterials = 'build/previous.probes.json';

async function workspace(t) {
  const path = await mkdtemp(join(tmpdir(), 'sortline-probes-test-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}

async function writeSingleCaseSuite(root, key = 'reflective') {
  const original = JSON.parse(await readFile(suiteFixture, 'utf8'));
  const selected = original.cases.find(({ id }) => id === key);
  const path = join(root, key + '.json');
  await writeFile(path, JSON.stringify({ ...original, cases: [selected] }));
  return path;
}

function stripTo(src, dst) {
  const result = spawnSync('/usr/bin/strip', ['-o', dst, src], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
}

async function materialsFromElf(elfPath, outputPath, filter = null, label = 'test materials') {
  const description = inspectElf(await readFile(elfPath));
  const probes = filter ? description.probes.filter(filter) : description.probes;
  const materials = normalizeProbeMaterials({ ...description, sourceName: label, probes });
  await writeFile(outputPath, materialDocumentBytes(materials));
  return { materials, description };
}

function cli(args) {
  const result = spawnSync(process.execPath, ['src/cli.mjs', ...args], {
    encoding: 'utf8',
    timeout: 30000,
    maxBuffer: 4 * 1024 * 1024,
  });
  assert.equal(result.error, undefined, result.error);
  return { status: result.status, json: JSON.parse(result.stdout), stderr: result.stderr };
}

test('strip keeps the Build ID and the same probe addresses, while other builds keep their own identity', async (t) => {
  const root = await workspace(t);
  const stripped = join(root, 'streamline.elf');
  stripTo(rolloutElf, stripped);
  const rollout = inspectElf(await readFile(rolloutElf));
  const identity = inspectElfIdentity(await readFile(stripped));
  assert.equal(identity.buildId, rollout.buildId);
  assert.equal(identity.sha256, createHash('sha256').update(await readFile(stripped)).digest('hex'));

  const bundle = JSON.parse(await readFile(streamlineMaterials, 'utf8'));
  const materials = normalizeProbeMaterials(bundle);
  const matched = bindProbeMaterials(materials, identity, await readFile(stripped));
  assert.equal(matched.status, 'matched');
  assert.equal(matched.matchBasis, 'build-id');
  assert.equal(matched.coverage.phase.coverage, 'complete');
  assert.equal(matched.coverage.route.coveredProbes, 4);

  // The previous build ships the same event names (including optical) but a
  // different Build ID and shifted addresses: station names are not identity.
  const previous = normalizeProbeMaterials(JSON.parse(await readFile(previousMaterials, 'utf8')));
  const rejected = bindProbeMaterials(previous, identity, await readFile(stripped));
  assert.equal(rejected.status, 'mismatch');
  assert.deepEqual(rejected.reasons, ['build-id-mismatch']);
  assert.notEqual(previous.buildId, identity.buildId);
  assert.ok(previous.probes.some((probe) => probe.event === 'optical'));

  // A map with no identity claims cannot be confirmed as the component's map.
  const anonymous = normalizeProbeMaterials({ probes: materials.probes });
  const unverified = bindProbeMaterials(anonymous, identity, await readFile(stripped));
  assert.equal(unverified.status, 'unverified');

  // Addresses outside the executable segments invalidate the map structurally.
  const bogus = normalizeProbeMaterials({
    buildId: identity.buildId,
    probes: materials.probes.map((probe, index) => index === 0 ? { ...probe, pc: '00000000deadbeef' } : probe),
  });
  const outOfRange = bindProbeMaterials(bogus, identity, await readFile(stripped));
  assert.equal(outOfRange.status, 'mismatch');
  assert.ok(outOfRange.reasons.includes('probe-addresses-outside-executable'));
});

test('a stripped release with same-build materials joins the release flow and blocks on the hidden uncertain scan', async (t) => {
  const root = await workspace(t);
  const archive = new Archive(join(root, 'evidence'));
  const started = performance.now();
  const result = await assess({
    archive,
    suitePath: suiteFixture,
    referencePath: referenceElf,
    candidatePath: streamlineElf,
    candidateProbesPath: streamlineMaterials,
  });
  assert.equal(result.outcome, 'created');
  const report = result.report;
  assert.equal(report.summary.decision, 'blocked');
  assert.deepEqual(report.summary.counts, { approved: 4, inconclusive: 0, blocked: 1 });
  assert.deepEqual(report.summary.affected, ['reflective']);
  assert.ok(performance.now() - started < 30000);

  const binding = report.probeBindings.candidate.binding;
  assert.equal(binding.status, 'matched');
  assert.equal(binding.actual.buildId, report.controllers.candidate.buildId);
  assert.equal(report.controllers.candidate.stripped, true);
  assert.deepEqual(report.controllers.candidate.probes, []);
  const dossierFiles = await readdir(archive.path(report.id));
  assert.ok(dossierFiles.includes('candidate.probes.json'));
  assert.ok(dossierFiles.includes('candidate.elf'));

  const reflective = report.cases[1];
  assert.equal(reflective.id, 'reflective');
  const candidate = reflective.candidate.analysis;
  assert.equal(candidate.output, 'optical\n'.trim());
  assert.equal(candidate.route, 'optical');
  assert.equal(candidate.phase, 'uncertain');
  assert.deepEqual(candidate.path, ['begin', 'uncertain', 'optical', 'commit', 'end']);
  assert.equal(candidate.probeSource.kind, 'external');
  assert.equal(candidate.probeSource.status, 'matched');
  assert.equal(candidate.attribution.phase.status, 'observed');
  assert.equal(candidate.attribution.phase.value, 'uncertain');
  assert.equal(candidate.attribution.route.status, 'observed');
  assert.deepEqual(reflective.reasons.map((reason) => reason.code), ['phase', 'path-changed']);

  const verified = await review(archive, report.id);
  assert.equal(verified.status, 'verified');
  assert.equal(verified.traces.length, 10);
  assert.equal(verified.probeCorrespondence.candidate.status, 'matched');
  assert.equal(verified.results[1].disposition, 'blocked');
  assert.equal(verified.results[1].candidateStages.phase.status, 'observed');
  assert.equal(verified.results[1].candidateStages.phase.value, 'uncertain');

  // The signer holds only the copied case file: bundle and verify offline.
  const bundleOut = join(root, 'case-file');
  const bundled = await archive.bundle(report.id, bundleOut);
  const offlineArchive = new Archive(bundleOut);
  const offlineReview = await review(offlineArchive, report.id);
  assert.equal(offlineReview.status, 'verified');
  assert.equal(offlineReview.probeCorrespondence.candidate.materialFile, 'candidate.probes.json');

  const cliVerify = cli(['verify', '--id', report.id, '--store', bundleOut]);
  assert.equal(cliVerify.status, 0, cliVerify.stderr);
  assert.equal(cliVerify.json.status, 'verified');

  // CLI process contract: matching materials yield exit code 3 (blocked).
  const cliStore = join(root, 'cli-store');
  const matchedCli = cli([
    'assess', '--suite', suiteFixture, '--reference', referenceElf,
    '--candidate', streamlineElf, '--candidate-probes', streamlineMaterials,
    '--store', cliStore,
  ]);
  assert.equal(matchedCli.status, 3, matchedCli.stderr);
  assert.equal(matchedCli.json.decision, 'blocked');
});

test('missing probe materials keep the stdout observation but make release inconclusive with explicit reasons', async (t) => {
  const root = await workspace(t);
  const archive = new Archive(join(root, 'evidence'));
  const result = await assess({
    archive, suitePath: suiteFixture, referencePath: referenceElf, candidatePath: streamlineElf,
  });
  const report = result.report;
  assert.equal(report.summary.decision, 'inconclusive');
  assert.deepEqual(report.summary.counts, { approved: 0, inconclusive: 5, blocked: 0 });
  assert.equal(report.probeBindings.candidate.binding.status, 'missing');
  assert.equal(report.probeBindings.candidate.materialFile, null);
  const files = await readdir(archive.path(report.id));
  assert.ok(!files.some((name) => name.endsWith('.probes.json')));

  for (const [index, item] of report.cases.entries()) {
    const analysis = item.candidate.analysis;
    // The program's own stdout still reports the station for every case.
    assert.equal(analysis.output, report.suite.cases[index].expect.route);
    assert.equal(analysis.route, null);
    assert.equal(analysis.phase, null);
    assert.deepEqual(analysis.path, []);
    for (const stage of ['begin', 'phase', 'route', 'commit', 'end']) {
      assert.equal(analysis.attribution[stage].status, 'unattributed');
      assert.equal(analysis.attribution[stage].reason, 'probe-coverage');
    }
    assert.ok(item.reasons.some((reason) => reason.code === 'probe-materials-missing'));
  }
  // The optical stdout evidence is preserved for the reflective case.
  assert.equal(report.cases[1].candidate.analysis.output, 'optical');

  const verified = await review(archive, report.id);
  assert.equal(verified.status, 'verified');
  assert.equal(verified.results.every((entry) => entry.disposition === 'inconclusive'), true);

  const cliMissing = cli([
    'assess', '--suite', suiteFixture, '--reference', referenceElf,
    '--candidate', streamlineElf, '--store', join(root, 'cli-store'),
  ]);
  assert.equal(cliMissing.status, 4, cliMissing.stderr);
  assert.equal(cliMissing.json.decision, 'inconclusive');

  const probeCheck = cli(['probe-check', '--elf', streamlineElf, '--materials', streamlineMaterials]);
  assert.equal(probeCheck.status, 0);
  assert.equal(probeCheck.json.matched, true);
  const wrongCheck = cli(['probe-check', '--elf', streamlineElf, '--materials', previousMaterials]);
  assert.equal(wrongCheck.status, 4);
  assert.equal(wrongCheck.json.binding.status, 'mismatch');
});

test('mismatched previous-build materials are archived, rejected for attribution, and reported by identity', async (t) => {
  const root = await workspace(t);
  const archive = new Archive(join(root, 'evidence'));
  const result = await assess({
    archive, suitePath: suiteFixture, referencePath: referenceElf,
    candidatePath: streamlineElf, candidateProbesPath: previousMaterials,
  });
  const report = result.report;
  assert.equal(report.summary.decision, 'inconclusive');
  const binding = report.probeBindings.candidate.binding;
  assert.equal(binding.status, 'mismatch');
  assert.deepEqual(binding.reasons, ['build-id-mismatch']);
  assert.equal(binding.declared.buildId, inspectElf(await readFile(referenceElf)).buildId);
  assert.equal(binding.actual.buildId, report.controllers.candidate.buildId);
  assert.notEqual(binding.declared.buildId, binding.actual.buildId);

  const reflective = report.cases[1].candidate.analysis;
  assert.equal(reflective.output, 'optical');
  assert.deepEqual(reflective.path, []);
  assert.equal(reflective.probeSource.status, 'mismatch');
  assert.ok(report.cases[1].reasons.some((reason) => reason.code === 'probe-materials-mismatch' &&
    reason.observed.actualBuildId === binding.actual.buildId));

  // The delivered (wrong) materials are preserved verbatim in the dossier.
  const archived = await readFile(join(archive.path(report.id), 'candidate.probes.json'));
  const delivered = await readFile(previousMaterials);
  assert.ok(archived.equals(delivered));

  const verified = await review(archive, report.id);
  assert.equal(verified.status, 'verified');
  assert.equal(verified.probeChain[0].status, 'mismatch');
});

test('partial materials separate unprovable stages from stages genuinely not traversed', async (t) => {
  const root = await workspace(t);
  const suitePath = await writeSingleCaseSuite(root);
  const archive = new Archive(join(root, 'evidence'));

  // Map covering every probe except the two scan-state probes.
  const noPhasePath = join(root, 'no-phase.json');
  await materialsFromElf(rolloutElf, noPhasePath,
    (probe) => !['valid_scan', 'uncertain_scan'].includes(probe.name), 'partial no phase');
  const partial = await assess({
    archive, suitePath, referencePath: referenceElf,
    candidatePath: streamlineElf, candidateProbesPath: noPhasePath,
  });
  const report = partial.report;
  assert.equal(report.summary.decision, 'inconclusive');
  const analysis = report.cases[0].candidate.analysis;
  assert.equal(analysis.attribution.phase.status, 'unattributed');
  assert.equal(analysis.attribution.phase.coverage, 'none');
  assert.equal(analysis.attribution.phase.coveredProbes, 0);
  assert.equal(analysis.attribution.route.status, 'observed');
  assert.equal(analysis.attribution.route.value, 'optical');
  assert.equal(analysis.attribution.begin.status, 'observed');
  const gapReason = report.cases[0].reasons.find((reason) => reason.code === 'probe-coverage-gap');
  assert.ok(gapReason);
  assert.equal(gapReason.expected, 'phase');
  assert.equal(gapReason.observed.totalProbes, 2);
  await review(archive, report.id);

  // Interrupted build exits 71 immediately after cycle_begin. Strip it and use
  // a partial map containing only begin and end.
  const interruptedStripped = join(root, 'interrupted-stripped.elf');
  stripTo(interruptedElf, interruptedStripped);
  const partialBeginEnd = join(root, 'interrupted-begin-end.json');
  await materialsFromElf(interruptedElf, partialBeginEnd,
    (probe) => ['cycle_begin', 'cycle_end'].includes(probe.name), 'partial begin+end');

  const partialInterrupted = await assess({
    archive, suitePath, referencePath: referenceElf,
    candidatePath: interruptedStripped, candidateProbesPath: partialBeginEnd,
  });
  const piReport = partialInterrupted.report.cases[0];
  const pi = piReport.candidate.analysis;
  assert.equal(piReport.candidate.capture.termination, 'guest-error');
  assert.equal(piReport.candidate.capture.exitCode, 71);
  assert.equal(pi.attribution.begin.status, 'observed');
  // End probe is covered and the process exited on its own: end truly did not run.
  assert.equal(pi.attribution.end.status, 'not-traversed');
  // Uncovered stages are unprovable, never reported as absent.
  for (const stage of ['phase', 'route', 'commit']) {
    assert.equal(pi.attribution[stage].status, 'unattributed', stage);
  }
  await review(archive, partialInterrupted.report.id);

  // With the complete map for the same interrupted build, all later stages are
  // proven not traversed.
  const fullInterrupted = join(root, 'interrupted-full.json');
  await materialsFromElf(interruptedElf, fullInterrupted, null, 'full interrupted');
  const fullRun = await assess({
    archive, suitePath, referencePath: referenceElf,
    candidatePath: interruptedStripped, candidateProbesPath: fullInterrupted,
  });
  const fi = fullRun.report.cases[0].candidate.analysis;
  assert.equal(fi.attribution.begin.status, 'observed');
  for (const stage of ['phase', 'route', 'commit', 'end']) {
    assert.equal(fi.attribution[stage].status, 'not-traversed', stage);
  }
  assert.equal(fullRun.report.summary.decision, 'inconclusive');
  await review(archive, fullRun.report.id);
});

test('symbol-only dossiers keep the baseline layout and remain replayable without probe files', async (t) => {
  const root = await workspace(t);
  const suitePath = await writeSingleCaseSuite(root);
  const archive = new Archive(join(root, 'evidence'));
  const result = await assess({ archive, suitePath, referencePath: referenceElf, candidatePath: rolloutElf });
  assert.equal(result.report.summary.decision, 'blocked');
  assert.equal(Object.hasOwn(result.report, 'probeBindings'), false);
  const names = (await readdir(archive.path(result.report.id))).sort();
  assert.deepEqual(names, [
    '001-candidate.trace', '001-reference.trace', 'candidate.elf',
    'manifest.json', 'reference.elf', 'report.json',
  ]);
  const verified = await review(archive, result.report.id);
  assert.equal(verified.status, 'verified');
  assert.equal(verified.probeCorrespondence.candidate.source, 'elf-symbols');
  assert.equal(verified.results[0].disposition, 'blocked');
});

test('tampered archived probe materials or ELF fail offline review', async (t) => {
  const root = await workspace(t);
  const archive = new Archive(join(root, 'evidence'));
  const result = await assess({
    archive, suitePath: 'fixtures/intake.json', referencePath: referenceElf,
    candidatePath: streamlineElf, candidateProbesPath: streamlineMaterials,
  });
  const id = result.report.id;
  const materialsPath = join(archive.path(id), 'candidate.probes.json');
  const tampered = Buffer.from(await readFile(materialsPath));
  tampered[40] ^= 0xff;
  await writeFile(materialsPath, tampered);
  await assert.rejects(review(archive, id), /checksum mismatch|integrity/);

  // Restore materials, then corrupt the archived component ELF.
  await writeFile(materialsPath, await readFile(streamlineMaterials));
  const elfPath = join(archive.path(id), 'candidate.elf');
  const elf = Buffer.from(await readFile(elfPath));
  elf[elf.length - 100] ^= 0x01;
  await writeFile(elfPath, elf);
  await assert.rejects(review(archive, id), /controller checksum mismatch|integrity/);
});
