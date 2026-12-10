import { sha256 } from '../contract/suite.mjs';
import { loadController } from '../elf/controller.mjs';
import {
  bindProbeMaterials,
  emptyCoverage,
  loadProbeMaterialsFile,
} from '../elf/probe-materials.mjs';

// Prepare one acceptance side (reference or candidate):
//  - always load the exact ELF bytes that will be executed and archived;
//  - symbol-bearing ELFs keep their own complete probe table as authoritative;
//  - stripped ELFs rely on externally delivered materials; missing, mismatched
//    or identity-less materials yield an empty attribution map and an explicit
//    binding status instead of silently guessing ownership.
export async function prepareRoleAttribution({ role, elfPath, materialsPath }) {
  const loaded = await loadController(elfPath);
  const { bytes, description } = loaded;

  let materialBytes = null;
  let materials = null;
  if (materialsPath) {
    const loadedMaterials = await loadProbeMaterialsFile(materialsPath);
    materialBytes = loadedMaterials.bytes;
    materials = loadedMaterials.materials;
  }

  const identity = {
    sha256: description.sha256,
    buildId: description.buildId,
    length: description.length,
  };
  const isStripped = description.stripped === true;

  let record = null;
  let analysisController = description;

  if (materials) {
    const binding = bindProbeMaterials(materials, identity, bytes);
    record = {
      materialFile: role + '.probes.json',
      materialSha256: sha256(materialBytes),
      materialBytes: materialBytes.length,
      document: materials,
      binding,
    };
  }

  if (isStripped) {
    if (!materials) {
      record = {
        materialFile: null,
        materialSha256: null,
        materialBytes: null,
        document: null,
        binding: {
          status: 'missing',
          reasons: ['probe-materials-absent'],
          matchBasis: null,
          mapSha256: null,
          probeCount: 0,
          actual: { buildId: identity.buildId, elfSha256: identity.sha256, length: identity.length },
          declared: { buildId: null, sourceElfSha256: null },
          coverage: emptyCoverage(),
          coveredEvents: [],
        },
      };
      analysisController = {
        ...description,
        probes: [],
        probeSource: { kind: 'external', status: 'missing' },
      };
    } else if (record.binding.status === 'matched') {
      analysisController = {
        ...description,
        probes: materials.probes,
        probeSource: {
          kind: 'external',
          status: 'matched',
          matchBasis: record.binding.matchBasis,
          mapSha256: record.binding.mapSha256,
          materialSha256: record.materialSha256,
        },
      };
    } else {
      analysisController = {
        ...description,
        probes: [],
        probeSource: {
          kind: 'external',
          status: record.binding.status,
          reasons: record.binding.reasons,
          declaredBuildId: record.binding.declared.buildId,
          actualBuildId: record.binding.actual.buildId,
        },
      };
    }
  } else if (materials) {
    analysisController = {
      ...description,
      probeSource: { kind: 'elf-symbols', externalMaterials: record.binding.status },
    };
  }

  return { description, bytes, materialBytes, record, analysisController };
}

export async function evaluateProbeMaterials(elfPath, materialsPath) {
  const prepared = await prepareRoleAttribution({ role: 'candidate', elfPath, materialsPath });
  const { description, record } = prepared;
  return {
    matched: record.binding.status === 'matched',
    elf: {
      sha256: description.sha256,
      buildId: description.buildId,
      length: description.length,
      stripped: description.stripped === true,
      symbolTables: description.symbolTables ?? 1,
    },
    materials: record.document
      ? {
          buildId: record.document.buildId,
          sourceElfSha256: record.document.sourceElfSha256,
          sourceName: record.document.sourceName,
          probeCount: record.document.probes.length,
          events: record.document.probes.map((probe) => probe.event),
        }
      : null,
    binding: record.binding,
  };
}
