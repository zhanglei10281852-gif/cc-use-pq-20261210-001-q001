import { decodeJson, InputError, readBounded, sha256 } from '../contract/suite.mjs';
import {
  coverageSummary,
  eventToSymbol,
  probeEventValues,
  probeEvents,
} from '../contract/probes.mjs';
import { probesFitExecutable } from './controller.mjs';

export const PROBE_MATERIAL_KIND = 'sortline-controller-probe-materials';
export const PROBE_MATERIAL_SCHEMA = 1;
export const maxMaterialsBytes = 512 * 1024;

const buildIdPattern = /^[0-9a-f]{40}$/;
const shaPattern = /^[0-9a-f]{64}$/;
const pcPattern = /^(?:0x)?[0-9a-f]{1,16}$/i;

export class ProbeMaterialError extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'ProbeMaterialError';
  }
}

function asPlainObject(value, at) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new InputError(at, 'expected a probe materials document object');
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new InputError(at, 'expected a plain probe materials document');
  }
  return value;
}

function normalizeBuildId(value, at) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || !buildIdPattern.test(value.toLowerCase())) {
    throw new InputError(at + '.buildId', 'expected a 40 character GNU Build ID hex string');
  }
  return value.toLowerCase();
}

function normalizeSha(value, at) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || !shaPattern.test(value.toLowerCase())) {
    throw new InputError(at, 'expected a 64 character SHA-256 hex string');
  }
  return value.toLowerCase();
}

function normalizePc(value, at) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return value.toString(16).padStart(16, '0');
  }
  if (typeof value === 'string' && pcPattern.test(value.trim())) {
    return BigInt(value.trim().startsWith('0x') ? value.trim() : '0x' + value.trim())
      .toString(16)
      .padStart(16, '0');
  }
  throw new InputError(at, 'expected a hexadecimal probe address');
}

// Accepts the supplier bundle, the `inspect` description shape produced from
// the same build's symbol-bearing ELF (`{ buildId, sha256, probes }`), or a
// bare `{ probes }` map. Only the nine documented probe events are admissible.
export function normalizeProbeMaterials(raw, { at = 'probe-materials' } = {}) {
  const doc = Array.isArray(raw) ? { probes: raw } : asPlainObject(raw, at);
  const rawProbes = doc.probes;
  if (!Array.isArray(rawProbes) || rawProbes.length === 0) {
    throw new InputError(at + '.probes', 'expected a non-empty probe list');
  }
  if (rawProbes.length > Object.keys(probeEvents).length) {
    throw new InputError(at + '.probes', 'cannot contain more than the nine documented probes');
  }
  const probes = [];
  const seenEvents = new Set();
  for (const [index, entry] of rawProbes.entries()) {
    const where = at + '.probes[' + index + ']';
    asPlainObject(entry, where);
    const event = entry.event;
    if (typeof event !== 'string' || !probeEventValues.has(event)) {
      throw new InputError(where + '.event', 'unknown probe event');
    }
    const expectedSymbol = eventToSymbol[event];
    const symbol = typeof entry.name === 'string' && entry.name.length > 0 ? entry.name : expectedSymbol;
    if (probeEvents[symbol] !== event) {
      throw new InputError(where + '.name', 'probe symbol ' + symbol + ' does not map to event ' + event);
    }
    if (seenEvents.has(event)) {
      throw new InputError(where, 'duplicate probe event ' + event);
    }
    seenEvents.add(event);
    const pc = normalizePc(entry.pc, where + '.pc');
    const size = Number(entry.size);
    if (!Number.isSafeInteger(size) || size <= 0 || size > 1024 * 1024) {
      throw new InputError(where + '.size', 'expected a positive probe size within 1 MiB');
    }
    probes.push({ name: symbol, event, pc, size });
  }
  probes.sort((a, b) => (a.pc < b.pc ? -1 : a.pc > b.pc ? 1 : 0));
  const buildId = normalizeBuildId(doc.buildId, at);
  const sourceElfSha256 = normalizeSha(doc.sourceElfSha256 ?? doc.elfSha256 ?? doc.sha256, at);
  return {
    schema: PROBE_MATERIAL_SCHEMA,
    kind: PROBE_MATERIAL_KIND,
    buildId,
    sourceElfSha256,
    sourceName: typeof doc.sourceName === 'string' ? doc.sourceName : typeof doc.source === 'string' ? doc.source : null,
    generatedAt: typeof doc.generatedAt === 'string' ? doc.generatedAt : null,
    probes,
  };
}

export function canonicalMapSha256(materials) {
  const canonical = materials.probes.map(({ name, event, pc, size }) => [name, event, pc, size]);
  return sha256(Buffer.from(JSON.stringify(canonical)));
}

export function emptyCoverage() {
  return coverageSummary(new Set());
}

// Bind delivered materials to the exact ELF that was executed. Build ID is the
// correlation that survives stripping; an exact ELF SHA-256 is an equally
// strong basis when the materials describe the run file itself. Station/event
// names alone never establish identity.
export function bindProbeMaterials(materials, identity, elfBytes = null) {
  const reasons = [];
  const actualBuildId = identity.buildId ?? null;
  const actualElfSha256 = identity.sha256 ?? null;
  const declaredBuildId = materials.buildId;
  const declaredSourceSha = materials.sourceElfSha256;

  const buildIdMatches = declaredBuildId !== null && declaredBuildId === actualBuildId;
  const shaMatches = declaredSourceSha !== null && declaredSourceSha === actualElfSha256;
  const matchBasis = buildIdMatches && shaMatches ? 'both' : buildIdMatches ? 'build-id' : shaMatches ? 'elf-sha256' : null;

  let rangesFit = true;
  if (elfBytes) {
    rangesFit = probesFitExecutable(elfBytes, materials.probes);
    if (!rangesFit) reasons.push('probe-addresses-outside-executable');
  }

  let status;
  if (matchBasis && rangesFit) {
    status = 'matched';
  } else if ((declaredBuildId !== null && !buildIdMatches) || (declaredSourceSha !== null && !shaMatches && declaredBuildId === null)) {
    // An explicit identity claim contradicts the run ELF (the common
    // "grabbed the previous build's materials" case).
    status = 'mismatch';
    if (declaredBuildId !== null && !buildIdMatches) reasons.push('build-id-mismatch');
    if (declaredSourceSha !== null && !shaMatches && declaredBuildId === null) reasons.push('elf-sha256-mismatch');
  } else if (!matchBasis) {
    status = 'unverified';
    reasons.push('probe-materials-without-identity');
  } else {
    status = 'mismatch';
    reasons.push('probe-map-not-applicable');
  }

  const availableSymbols = new Set(materials.probes.map((probe) => probe.name));
  return {
    status,
    reasons,
    matchBasis,
    mapSha256: canonicalMapSha256(materials),
    probeCount: materials.probes.length,
    actual: { buildId: actualBuildId, elfSha256: actualElfSha256, length: identity.length ?? null },
    declared: { buildId: declaredBuildId, sourceElfSha256: declaredSourceSha },
    coverage: coverageSummary(availableSymbols),
    coveredEvents: materials.probes.map((probe) => probe.event),
  };
}

export function materialDocumentBytes(materials) {
  return Buffer.from(JSON.stringify(materials, null, 2) + '\n');
}

export async function loadProbeMaterialsFile(path) {
  const bytes = await readBounded(path, maxMaterialsBytes);
  const raw = decodeJson(bytes, 'probe-materials');
  return { bytes, materials: normalizeProbeMaterials(raw) };
}
