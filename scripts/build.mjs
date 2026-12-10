import { mkdir, readdir, readFile, writeFile, copyFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectElf, inspectElfIdentity } from '../src/elf/controller.mjs';
import { normalizeProbeMaterials, materialDocumentBytes } from '../src/elf/probe-materials.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
export const artifacts = ['reference', 'rollout', 'interrupted'];

function execute(program, args) {
  const run = spawnSync(program, args, { cwd: root, stdio: 'inherit', timeout: 20000 });
  if (run.error) throw run.error;
  if (run.status !== 0) throw new Error(program + ' failed: ' + run.status);
}

async function checkTree(path) {
  for (const entry of await readdir(path, { withFileTypes: true })) {
    const child = join(path, entry.name);
    if (entry.isDirectory()) await checkTree(child);
    else if (child.endsWith('.mjs')) execute(process.execPath, ['--check', child]);
  }
}

async function writeProbeMaterials(sourceName, elfPath, outputPath, label) {
  const sourceBytes = await readFile(elfPath);
  const description = inspectElf(sourceBytes);
  const materials = normalizeProbeMaterials({
    ...description,
    sourceName: label ?? sourceName,
    generatedAt: new Date(0).toISOString(),
  });
  await writeFile(outputPath, materialDocumentBytes(materials), { mode: 0o644 });
  return { buildId: description.buildId, probeCount: description.probes.length };
}

async function stripElf(input, output) {
  execute('/usr/bin/strip', ['-o', output, input]);
  const stripped = await readFile(output);
  return inspectElfIdentity(stripped);
}

await mkdir(join(root, 'build'), { recursive: true });
for (const [variant, name] of artifacts.entries()) {
  execute('/usr/bin/gcc', [
    '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-static', '-fno-pie',
    '-no-pie', '-Wl,--build-id=sha1', '-DFIRMWARE=' + variant,
    'fixtures/controller.c', '-o', 'build/' + name + '.elf',
  ]);
}

// The streamlined release is the stripped rollout build (same source build as
// build/rollout.elf, whose symbols the supplier uses to issue probe materials).
// `strip` keeps the GNU Build ID and every probe address, so the delivered
// probe map binds to the exact stripped file through the Build ID.
const streamlineIdentity = await stripElf('build/rollout.elf', 'build/streamline.elf');
await copyFile(join(root, 'build/streamline.elf'), join(root, 'build/rollout-stripped.elf'));
const rolloutMaterials = await writeProbeMaterials(
  'rollout', join(root, 'build/rollout.elf'), join(root, 'build/streamline.probes.json'),
  'sortline streamline (stripped rollout) same-build probe materials',
);
await writeFile(join(root, 'build/rollout.probes.json'),
  await readFile(join(root, 'build/streamline.probes.json')));
if (streamlineIdentity.buildId !== rolloutMaterials.buildId) {
  throw new Error('stripped streamline Build ID does not match its probe materials');
}

// A stripped clean reference and its map support symbol-free reference reviews.
const referenceStrippedIdentity = await stripElf('build/reference.elf', 'build/reference-stripped.elf');
const referenceMaterials = await writeProbeMaterials(
  'reference', join(root, 'build/reference.elf'), join(root, 'build/reference-stripped.probes.json'),
  'sortline reference same-build probe materials',
);
await writeFile(join(root, 'build/previous.probes.json'),
  materialDocumentBytes(normalizeProbeMaterials({
    ...inspectElf(await readFile(join(root, 'build/reference.elf'))),
    sourceName: 'previous release probe materials (legacy build)',
    generatedAt: new Date(0).toISOString(),
  })), { mode: 0o644 });
if (referenceStrippedIdentity.buildId !== referenceMaterials.buildId) {
  throw new Error('stripped reference Build ID does not match its probe materials');
}

await checkTree(join(root, 'src'));
await checkTree(join(root, 'scripts'));
console.log('Built and checked ' + artifacts.length + ' controller programs plus stripped releases and probe materials.');
