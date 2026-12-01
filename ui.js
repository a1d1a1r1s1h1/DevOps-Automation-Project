'use strict';
const $ = id => document.getElementById(id);
const element = (tag, value, className) => {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (className) node.className = className;
  return node;
};
const format = value => JSON.stringify(value, null, 2);
const count = number => number.toLocaleString();
let baseline;

function status(id, message, error = false) {
  $(id).textContent = message;
  $(id).classList.toggle('error', error);
}

function graph(report) {
  const picker = element('select');
  picker.id = 'statement';
  const label = element('label', 'Statement');
  label.htmlFor = picker.id;
  report.statements.forEach((row, index) => {
    const option = element('option', (index + 1) + '. ' + row.sid + ' · ' + row.effect);
    option.value = index;
    picker.append(option);
  });
  const nodes = element('div', undefined, 'graph');
  const detail = element('div');
  let active = 1;
  function draw() {
    const row = report.statements[Number(picker.value)];
    const parts = [
      [row.principalField, row.principal === undefined ? 'Attached identity' : typeof row.principal === 'string' ? row.principal : JSON.stringify(row.principal), row.principal === undefined ? 'The identity is inferred from the policy attachment.' : format(row.principal)],
      [row.action.field, row.action.values.join(', '), count(row.actions.length) + ' matching action names' + '\n' + row.actions.join('\n')],
      [row.resource.field, row.resource.values.join(', ') || 'Role receiving this trust policy', row.resource.values.join('\n') || 'The containing role supplies the resource.'],
    ];
    function select(index) {
      active = index;
      Array.from(nodes.children).forEach((node, position) => node.setAttribute('aria-pressed', String(position === active)));
      detail.replaceChildren(element('strong', parts[index][0] + ' details'), element('pre', parts[index][2]));
      if (row.condition) detail.append(element('strong', 'Condition'), element('pre', format(row.condition)));
    }
    nodes.replaceChildren(...parts.map(([name, summary], index) => {
      const button = element('button', undefined, 'node');
      button.append(element('strong', name), element('span', summary));
      button.addEventListener('click', () => select(index));
      return button;
    }));
    select(active);
  }
  picker.addEventListener('change', draw);
  $('graph').replaceChildren(label, picker, nodes, detail);
  draw();
}

function analyze() {
  status('compare-status', '');
  $('comparison').replaceChildren();
  try {
    baseline = AccessLens.analyze($('policy').value);
    const { score, findings, statements, allowed } = baseline;
    const level = score >= 75 ? 'high' : score >= 40 ? 'elevated' : score ? 'low' : 'none';
    $('score').textContent = score;
    $('score').parentElement.style.setProperty('--score', score);
    $('score').parentElement.dataset.level = level;
    $('overview').dataset.level = level;
    $('overview').textContent = { high: 'High risk', elevated: 'Elevated risk', low: 'Low risk', none: 'No weighted findings' }[level];
    $('metrics').replaceChildren(...[
      [statements.length, 'Statements'],
      [allowed.length, 'Allowed action names'],
      [findings.length, 'Findings'],
    ].map(([value, name]) => {
      const tile = element('div', undefined, 'stat');
      tile.append(element('strong', count(value)), element('span', name));
      return tile;
    }));
    $('metrics').hidden = false;
    graph(baseline);
    $('findings').replaceChildren(...[...findings].sort((a, b) => b.weight - a.weight).map(finding => {
      const severity = finding.weight >= 45 ? 'critical' : finding.weight >= 30 ? 'high' : finding.weight >= 15 ? 'medium' : finding.weight ? 'low' : 'info';
      const row = element('article', undefined, 'finding ' + severity);
      const meta = element('div', undefined, 'meta');
      meta.append(element('span', severity, 'badge'), element('small', statements[finding.index].sid + ' · ' + (finding.weight ? finding.weight + ' points' : 'Catalog notice')));
      row.append(meta);
      row.append(element('strong', finding.title), element('p', finding.recommendation));
      return row;
    }));
    if (!findings.length) $('findings').append(element('p', 'No patterns flagged by the current checks.'));
    status('status', 'Policy analyzed.');
  } catch (error) {
    baseline = undefined;
    $('score').textContent = '—';
    $('score').parentElement.style.setProperty('--score', 0);
    delete $('score').parentElement.dataset.level;
    delete $('overview').dataset.level;
    $('overview').textContent = 'Analyze a policy to see its risk score.';
    $('metrics').hidden = true;
    $('graph').replaceChildren();
    $('findings').replaceChildren(element('p', 'Findings appear after analysis.'));
    status('status', error.message, true);
  }
}

function comparison() {
  $('comparison').replaceChildren();
  try {
    if (!baseline) throw new Error('Analyze a baseline policy first.');
    const revised = AccessLens.analyze($('revised').value);
    const diff = AccessLens.compare(baseline, revised);
    status('compare-status', 'Risk changed from ' + baseline.score + ' to ' + revised.score + '.');
    for (const [label, entries] of [
      ['Added Allow action names', diff.added],
      ['Removed Allow action names', diff.removed],
      ['Added statement rules', diff.addedRules],
      ['Removed statement rules', diff.removedRules],
    ]) {
      const details = element('details');
      details.append(element('summary', label + ' (' + count(entries.length) + ')'));
      details.append(element('pre', entries.length ? entries.map(item => typeof item === 'string' ? item : format(item)).join('\n') : 'None'));
      $('comparison').append(details);
    }
  } catch (error) {
    status('compare-status', error.message, true);
  }
}

function fileInput(source, destination, callback, statusId) {
  $(source).addEventListener('change', async event => {
    const file = event.target.files[0];
    if (!file) return;
    event.target.value = '';
    try {
      $(destination).value = await file.text();
      callback();
    } catch (error) {
      status(statusId, error.message, true);
    }
  });
}

$('sample').addEventListener('click', () => {
  $('policy').value = format({
    Version: '2012-10-17',
    Statement: [
      { Sid: 'StorageAccess', Effect: 'Allow', Action: 's3:Get*', Resource: '*' },
      { Sid: 'DelegateRole', Effect: 'Allow', Action: 'iam:PassRole', Resource: '*' },
      { Sid: 'ProtectArchive', Effect: 'Deny', Action: 's3:GetObject', Resource: 'arn:aws:s3:::example-archive/*' },
    ],
  });
  analyze();
});
$('analyze').addEventListener('click', analyze);
$('compare').addEventListener('click', comparison);
$('policy').addEventListener('input', () => {
  if (baseline) status('status', 'Policy edited. Analyze again to update the baseline.');
});
fileInput('upload', 'policy', analyze, 'status');
fileInput('revised-file', 'revised', comparison, 'compare-status');
