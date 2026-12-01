'use strict';
const fs = require('node:fs');
require('./catalog.js');
require('./engine.js');

function main(args) {
  const usage = 'Usage: node cli.cjs POLICY.json [--fail-at 0..100] [--json]';
  if (args.length === 1 && args[0] === '--help') {
    console.log(usage);
    return 0;
  }
  const [file, ...options] = args;
  if (!file || file.startsWith('--')) throw new Error(usage);
  let threshold;
  let json = false;
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--json' && !json) {
      json = true;
    } else if (options[i] === '--fail-at' && threshold === undefined && /^\d{1,3}$/.test(options[i + 1]) && Number(options[i + 1]) <= 100) {
      threshold = Number(options[++i]);
    } else {
      throw new Error(usage);
    }
  }
  const report = AccessLens.analyze(fs.readFileSync(file, 'utf8'));
  if (json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log('Risk ' + report.score + '/100 · ' + report.statements.length + ' statements · ' + report.allowed.length + ' Allow action names');
    for (const finding of report.findings) {
      const statement = report.statements[finding.index];
      console.log('- ' + statement.sid + ': ' + finding.title + ' (' + finding.weight + ')');
      console.log('  ' + finding.recommendation);
    }
  }
  return threshold !== undefined && report.score >= threshold ? 1 : 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
