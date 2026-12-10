import { phases, stations } from './suite.mjs';

// The controller's probe functions are the stable ownership vocabulary shared
// by the in-ELF symbol table and by externally delivered probe materials.
// Each C probe symbol maps to exactly one attributable event id.
export const probeEvents = Object.freeze({
  cycle_begin: 'begin',
  valid_scan: 'valid',
  uncertain_scan: 'uncertain',
  battery_lane: 'battery',
  optical_lane: 'optical',
  mixed_lane: 'mixed',
  review_lane: 'review',
  route_commit: 'commit',
  cycle_end: 'end',
});

// The five acceptance stages in canonical cycle order.
export const cycleStages = Object.freeze(['begin', 'phase', 'route', 'commit', 'end']);
export const stageIndex = Object.freeze(Object.fromEntries(cycleStages.map((stage, index) => [stage, index])));

// Every probe symbol that can evidence a stage. The phase and route stages have
// mutually exclusive probe alternatives, so coverage is counted per stage.
export const stageProbeSymbols = Object.freeze({
  begin: ['cycle_begin'],
  phase: ['valid_scan', 'uncertain_scan'],
  route: ['battery_lane', 'optical_lane', 'mixed_lane', 'review_lane'],
  commit: ['route_commit'],
  end: ['cycle_end'],
});

export const eventToSymbol = Object.freeze(
  Object.fromEntries(Object.entries(probeEvents).map(([symbol, event]) => [event, symbol])),
);

export const probeEventValues = Object.freeze(new Set(Object.values(probeEvents)));

export function stageOfEvent(event) {
  if (phases.includes(event)) return 'phase';
  if (stations.includes(event)) return 'route';
  return event;
}

// Coverage of one stage given the set of probe symbol names present in a map.
export function stageCoverage(stage, availableSymbols) {
  const symbols = stageProbeSymbols[stage] ?? [];
  const covered = symbols.filter((symbol) => availableSymbols.has(symbol)).length;
  return {
    stage,
    coveredProbes: covered,
    totalProbes: symbols.length,
    coverage: covered === symbols.length ? 'complete' : covered === 0 ? 'none' : 'partial',
  };
}

export function coverageSummary(availableSymbols) {
  const coverage = {};
  for (const stage of cycleStages) coverage[stage] = stageCoverage(stage, availableSymbols);
  return coverage;
}

export function hasAllProbeSymbols(availableSymbols) {
  return Object.keys(probeEvents).every((symbol) => availableSymbols.has(symbol));
}
