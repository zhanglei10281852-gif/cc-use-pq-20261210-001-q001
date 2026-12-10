import { review } from './review.mjs';

const dispositionLabels = Object.freeze({
  approved: '可放行',
  blocked: '阻止放行',
  inconclusive: '证据不足',
});
const stageLabels = Object.freeze({
  valid: '读数有效',
  uncertain: '读数待核查',
});
const routes = Object.freeze({
  battery: '动力电池',
  optical: '光伏材料',
  mixed: '混合料',
  review: '人工复核',
});
const eventLabels = Object.freeze({
  ...stageLabels,
  ...routes,
  begin: '开始扫描',
  commit: '确认工位',
  end: '扫描完成',
});
const terminationLabels = Object.freeze({
  complete: '已结束',
  'guest-error': '控制器异常退出',
  deadline: '达到时限',
  'trace-limit': '达到取证容量上限',
  'stdout-limit': '达到输出容量上限',
  cancelled: '已取消',
  signal: '进程中止',
});
const bindingLabels = Object.freeze({
  matched: '已核对匹配',
  mismatch: '与本构件不匹配',
  missing: '未提供资料',
  unverified: '身份无法确认',
});
const stageNameLabels = Object.freeze({
  begin: '开始扫描',
  phase: '扫描状态',
  route: '工位决策',
  commit: '确认工位',
  end: '扫描完成',
});
const attributionStatusLabels = Object.freeze({
  observed: '已有探针证据',
  'not-traversed': '完整资料下确未经过',
  unattributed: '资料未覆盖、无法归属',
});

function showLabel(labels, value) {
  return Object.hasOwn(labels, value) ? labels[value] : '未知';
}

function localizedPath(value) {
  return value.length === 0 ? '无可归属路径' : value.map((event) => showLabel(eventLabels, event)).join(' → ');
}

function describeAttribution(analysis) {
  if (!analysis.attribution) return null;
  const proven = [];
  const absent = [];
  const unproven = [];
  for (const stage of ['begin', 'phase', 'route', 'commit', 'end']) {
    const entry = analysis.attribution[stage];
    if (!entry) continue;
    const label = stageNameLabels[stage] +
      (entry.value ? '（' + showLabel(eventLabels, entry.value) + '）' : '');
    if (entry.status === 'observed') proven.push(label);
    else if (entry.status === 'not-traversed') absent.push(stageNameLabels[stage]);
    else unproven.push(stageNameLabels[stage] + '[' + (entry.reason === 'trace-incomplete' ? '日志截断' : '探针覆盖 ' + entry.coveredProbes + '/' + entry.totalProbes) + ']');
  }
  const lines = ['- 探针归属核对'];
  lines.push('  - 已证实阶段 · ' + (proven.length ? proven.join('、') : '无'));
  if (absent.length) lines.push('  - 完整资料下确实未经过 · ' + absent.join('、'));
  if (unproven.length) lines.push('  - 资料无法证明归属（不得视为未发生） · ' + unproven.join('、'));
  return lines;
}

function describeBinding(role, record) {
  if (!record) return null;
  const binding = record.binding ?? {};
  const roleName = role === 'reference' ? '参考构件' : '待验构件';
  const status = showLabel(bindingLabels, binding.status);
  const lines = [
    '- ' + roleName + '探针资料 · ' + status +
      (record.materialFile ? ' · 案卷内 ' + record.materialFile : ' · 案卷内无外置资料'),
  ];
  if (binding.actual?.buildId) lines.push('  - 实际运行 ELF Build ID `' + binding.actual.buildId + '`');
  if (binding.declared?.buildId) lines.push('  - 资料声明 Build ID `' + binding.declared.buildId + '`');
  if (binding.matchBasis) lines.push('  - 核对依据 · ' + binding.matchBasis);
  if (Array.isArray(binding.reasons) && binding.reasons.length) {
    lines.push('  - 核对结论码 · ' + binding.reasons.join('、'));
  }
  if (binding.coverage) {
    const coverage = ['begin', 'phase', 'route', 'commit', 'end']
      .map((stage) => stageNameLabels[stage] + ' ' + binding.coverage[stage].coverage +
        '(' + binding.coverage[stage].coveredProbes + '/' + binding.coverage[stage].totalProbes + ')')
      .join('，');
    lines.push('  - 探针覆盖 · ' + coverage);
  }
  return lines;
}

function describeSide(name, side) {
  const { analysis, capture } = side;
  const route = analysis.route === null ? '未证实' : showLabel(routes, analysis.route);
  const phase = analysis.phase === null ? '未证实' : showLabel(stageLabels, analysis.phase);
  const lines = [
    '- ' + name + ' · ' + showLabel(terminationLabels, capture.termination) +
      ' · ' + phase + ' · 探针工位 ' + route,
    '- 观察路径 · ' + localizedPath(analysis.path),
    '- 扫描区间指令记录 ' + analysis.cycleInstructionCount + ' 条 · 原始日志 ' + capture.traceBytes + ' 字节',
  ];
  if (analysis.output !== null) {
    lines.push('- 标准输出工位 · ' + showLabel(routes, analysis.output) +
      '（仅为程序输出证据，不等于探针归属）');
  }
  const attribution = describeAttribution(analysis);
  if (attribution) lines.push(...attribution);
  return lines;
}

function explain(reason) {
  const sideName = reason.side === 'reference' ? '参考固件' : '待验固件';
  if (reason.code === 'path-changed') {
    return '- 两版路径存在差异。';
  }
  if (reason.code === 'phase') {
    return '- ' + sideName + '的扫描状态为' + showLabel(stageLabels, reason.observed) +
      '，工况要求' + showLabel(stageLabels, reason.expected) + '。';
  }
  if (reason.code === 'route') {
    return '- ' + sideName + '进入' + showLabel(routes, reason.observed) +
      '，工况要求进入' + showLabel(routes, reason.expected) + '。';
  }
  if (reason.code === 'unverified-observation') {
    const counts = Object.entries(reason.observed).map(([name, count]) => name + ' × ' + count);
    return '- ' + sideName + '的证据缺口 · ' + counts.join('、') + '。';
  }
  if (reason.code === 'probe-materials-missing') {
    return '- ' + sideName + '为无符号精简构件，但案卷缺少同次构建的探针资料，扫描状态与工位路径无法归属；' +
      '标准输出仅能证明其报告的工位，放行无法办结。';
  }
  if (reason.code === 'probe-materials-mismatch') {
    const observed = reason.observed ?? {};
    return '- ' + sideName + '的探针资料与实际运行 ELF 不匹配（资料 Build ID ' +
      (observed.declaredBuildId ?? '未知') + '，构件 Build ID ' + (observed.actualBuildId ?? '未知') +
      '）；相同工位名不能证明资料拿对，该资料已被拒绝用于归属，放行无法办结。';
  }
  if (reason.code === 'probe-identity-unverified') {
    return '- ' + sideName + '的探针资料缺少可核对的构件身份（Build ID/SHA-256），无法证明属于实际运行构件，放行无法办结。';
  }
  if (reason.code === 'probe-coverage-gap') {
    const detail = reason.observed ?? {};
    return '- ' + sideName + '的探针资料只覆盖' + (detail.coveredProbes ?? '?') + '/' +
      (detail.totalProbes ?? '?') + '个' + stageNameLabels[reason.expected] + '探针，' +
      stageNameLabels[reason.expected] + '阶段无法归属；这表示证据不足，不代表该阶段没有发生。';
  }
  if (reason.code === 'stage-not-traversed') {
    return '- ' + sideName + '在完整探针资料下未观察到' + stageNameLabels[reason.expected] + '阶段，周期未完整走完。';
  }
  return '- ' + sideName + '有待核实的运行记录。';
}

export async function operatorNote(archive, id) {
  const report = await archive.read(id);
  await review(archive, id);
  const output = [
    '# 固件放行记录',
    '',
    '工况组 ' + report.suite.id + ' · ' + showLabel(dispositionLabels, report.summary.decision),
    '',
    '证据编号 `' + report.id + '`',
    '',
    '参考构件 `' + report.controllers.reference.buildId + '`',
    '',
    '待验构件 `' + report.controllers.candidate.buildId + '`',
    '',
    '可放行 ' + report.summary.counts.approved + ' 个，阻止放行 ' + report.summary.counts.blocked +
      ' 个，证据不足 ' + report.summary.counts.inconclusive + ' 个。',
  ];
  if (report.probeBindings) {
    output.push('', '## 探针资料与构件对应', '');
    for (const role of ['reference', 'candidate']) {
      const lines = describeBinding(role, report.probeBindings[role]);
      if (lines) output.push(...lines, '');
    }
  }
  for (const item of report.cases) {
    output.push(
      '',
      '## ' + item.id + ' · ' + showLabel(dispositionLabels, item.decision),
      '',
      ...describeSide('参考固件', item.reference),
      ...describeSide('待验固件', item.candidate),
      ...item.reasons.map(explain),
    );
  }
  return output.join('\n') + '\n';
}
