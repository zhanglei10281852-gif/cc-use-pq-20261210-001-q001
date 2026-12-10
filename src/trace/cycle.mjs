import {
  cycleStages,
  stageIndex,
  stageOfEvent,
  stageProbeSymbols,
  coverageSummary,
  hasAllProbeSymbols,
} from '../contract/probes.mjs';

const traceLine = /^Trace (\d+): 0x[0-9a-f]+ \[[0-9a-f]+\/([0-9a-f]{16})\/[0-9a-f]+\/[0-9a-f]+\](?: .*)?$/;
const cueLimit = 48;
const issueLimit = 16;
export const observedStages = Object.freeze(['begin', 'phase', 'route', 'commit', 'end']);

function describeMap(controller) {
  return new Map(controller.probes.map((probe) => [probe.pc, probe]));
}

function scanLines(trace, visit) {
  let start = 0;
  let ordinal = 0;
  while (start < trace.length) {
    const newline = trace.indexOf(10, start);
    const end = newline === -1 ? trace.length : newline;
    ordinal += 1;
    if (end > start) {
      const line = trace.toString('utf8', start, Math.min(start + 2048, end));
      visit(line, ordinal, newline === -1 || end - start > 2048);
    }
    start = end + 1;
  }
}

function makeIssueRecorder() {
  const issues = [];
  const counts = new Map();
  function add(code, line = null, detail = null) {
    counts.set(code, (counts.get(code) ?? 0) + 1);
    if (issues.length < issueLimit) issues.push({ code, line, detail });
  }
  function result() {
    return {
      issues,
      issueCounts: Object.fromEntries([...counts].sort(([a], [b]) => a.localeCompare(b))),
    };
  }
  return { add, result };
}

function validateSequence(cues, add) {
  let next = 0;
  const observations = { phase: null, route: null, committed: false, closed: false };
  for (const { event, line } of cues) {
    const stage = stageOfEvent(event);
    if (stage !== observedStages[next]) {
      add('out-of-sequence', line, observedStages[next] ?? 'end of cycle');
      continue;
    }
    if (stage === 'phase' || stage === 'route') observations[stage] = event;
    if (stage === 'commit') observations.committed = true;
    if (stage === 'end') observations.closed = true;
    next += 1;
  }
  if (next !== observedStages.length) {
    add('cycle-incomplete', null, observedStages[next]);
  }
  return observations;
}

// Partial maps may legitimately omit whole stages. Ordering is still checked for
// the cues that ARE attributed, while skipped stages become coverage gaps
// rather than sequence errors or proof of absence.
function validatePartialSequence(cues, add) {
  const observations = { phase: null, route: null, committed: false, closed: false };
  let next = 0;
  for (const { event, line } of cues) {
    const stage = stageOfEvent(event);
    const index = stageIndex[stage];
    if (index === undefined || index < next) {
      add('out-of-sequence', line, observedStages[next] ?? 'end of cycle');
      continue;
    }
    if ((stage === 'phase' || stage === 'route') && observations[stage] === null) {
      observations[stage] = event;
    }
    if (stage === 'commit') observations.committed = true;
    if (stage === 'end') observations.closed = true;
    next = index + 1;
  }
  return observations;
}

function decodeOutput(stdout, add) {
  const normalized = stdout.replace(/\r\n/g, '\n');
  if (!/^(battery|optical|mixed|review)\n$/.test(normalized)) {
    add('invalid-controller-output');
    return null;
  }
  return normalized.trimEnd();
}

function captureFailure(capture) {
  if (capture.termination === 'complete') return null;
  if (capture.termination === 'guest-error') {
    return { kind: capture.termination, detail: 'exit ' + capture.exitCode };
  }
  return { kind: capture.termination, detail: capture.signal };
}

// Distinguish three per-stage truths:
//  observed      - a covered probe for the stage actually fired in the trace;
//  not-traversed - the materials cover every alternative probe of the stage,
//                  the capture ran to its own exit, and none fired;
//  unattributed  - the map does not cover the stage (or the log was cut), so
//                  execution at that stage can neither be proven nor denied.
function buildAttribution(cues, availableSymbols, capture) {
  const traceIntact = capture.termination === 'complete' || capture.termination === 'guest-error';
  const hitsByStage = new Map(cycleStages.map((stage) => [stage, []]));
  for (const cue of cues) {
    const stage = stageOfEvent(cue.event);
    if (hitsByStage.has(stage)) hitsByStage.get(stage).push(cue);
  }
  const attribution = {};
  for (const stage of cycleStages) {
    const coverage = coverageSummary(availableSymbols)[stage];
    const hits = hitsByStage.get(stage);
    const entry = {
      stage,
      coverage: coverage.coverage,
      coveredProbes: coverage.coveredProbes,
      totalProbes: coverage.totalProbes,
      observations: hits.map(({ event, symbol, pc, line }) => ({ event, symbol, pc, line })),
    };
    if (hits.length > 0) {
      entry.status = 'observed';
      if (stage === 'phase' || stage === 'route') entry.value = hits[0].event;
    } else if (coverage.coverage === 'complete' && traceIntact) {
      entry.status = 'not-traversed';
    } else {
      entry.status = 'unattributed';
      entry.reason = coverage.coverage === 'complete' ? 'trace-incomplete' : 'probe-coverage';
    }
    attribution[stage] = entry;
  }
  return attribution;
}

export function analyzeCycle(controller, capture) {
  const indexed = describeMap(controller);
  const recorder = makeIssueRecorder();
  const cues = [];
  let instructionCount = 0;
  let cycleInstructionCount = 0;
  let cycleOpen = false;
  let firstThread = null;
  let unknownLines = 0;

  scanLines(capture.trace, (line, ordinal, incomplete) => {
    if (incomplete) {
      recorder.add('incomplete-trace-line', ordinal);
      return;
    }
    const entry = traceLine.exec(line);
    if (!entry) {
      unknownLines += 1;
      recorder.add('unexpected-trace-line', ordinal, line.slice(0, 160));
      return;
    }
    const [, thread, pc] = entry;
    instructionCount += 1;
    firstThread ??= thread;
    if (firstThread !== thread) recorder.add('multiple-threads', ordinal, thread);
    const probe = indexed.get(pc);
    if (probe?.event === 'begin') cycleOpen = true;
    if (cycleOpen) cycleInstructionCount += 1;
    if (probe?.event === 'end') cycleOpen = false;
    if (probe && cues.length < cueLimit) {
      cues.push({ event: probe.event, symbol: probe.name, pc, line: ordinal });
    } else if (probe) {
      recorder.add('too-many-probes', ordinal);
    }
  });

  if (instructionCount === 0) recorder.add('missing-execution');
  const availableSymbols = new Set((controller.probes ?? []).map((probe) => probe.name));
  const completeMap = hasAllProbeSymbols(availableSymbols);
  const observations = completeMap
    ? validateSequence(cues, recorder.add)
    : validatePartialSequence(cues, recorder.add);
  const output = decodeOutput(capture.stdout, recorder.add);
  if (output !== null && observations.route !== null && output !== observations.route) {
    recorder.add('route-output-conflict', null, observations.route + ' vs ' + output);
  }
  const failure = captureFailure(capture);
  if (failure) recorder.add('incomplete-execution', null, failure.kind);
  const diagnostics = recorder.result();
  const attribution = buildAttribution(cues, availableSymbols, capture);
  return {
    state: Object.keys(diagnostics.issueCounts).length === 0 ? 'verified' : 'insufficient',
    ...observations,
    output,
    path: cues.map(({ event }) => event),
    cues,
    instructionCount,
    cycleInstructionCount,
    unknownLines,
    completeMap,
    mapCoverage: coverageSummary(availableSymbols),
    attribution,
    probeSource: controller.probeSource ?? { kind: 'elf-symbols' },
    ...diagnostics,
  };
}

// Exposed for tests and tooling that reason about stage coverage without a run.
export { stageProbeSymbols };
