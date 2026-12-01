(function () {
  'use strict';
  const catalog = globalThis.AccessLensCatalog.actions;
  const known = new Map(catalog.map(([name, scoped]) => [name.toLowerCase(), Boolean(scoped)]));
  const array = value => Array.isArray(value) ? value : [value];
  const object = value => value && typeof value === 'object' && !Array.isArray(value);
  const wild = value => /[*?]/.test(value);
  const glob = value => {
    const parts = Array.from(value, char => {
      if (char === '*') return '.*';
      if (char === '?') return '.';
      return /[\\^$+.()|{}\[\]]/.test(char) ? '\\' + char : char;
    });
    return new RegExp('^' + parts.join('') + '$', 'i');
  };
  const stable = value => {
    if (Array.isArray(value)) return value.map(stable).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
    if (object(value)) return Object.fromEntries(Object.keys(value).sort().map(key => [key, stable(value[key])]));
    return value;
  };
  const own = (value, key) => Object.hasOwn(value, key);
  const permissionManagement = /^(iam:(passrole|createaccesskey|updateassumerolepolicy|put(user|role|group)policy|attach(user|role|group)policy|createpolicyversion|setdefaultpolicyversion))$/i;
  const sensitiveRead = /^(s3:getobject(version)?|secretsmanager:getsecretvalue|ssm:getparameters?(bypath)?|kms:decrypt|dynamodb:(scan|query|getitem))$/i;

  function analyze(input) {
    const policy = typeof input === 'string' ? JSON.parse(input.replace(/^\uFEFF/, '')) : input;
    if (!object(policy) || !own(policy, 'Statement') || !array(policy.Statement).length) {
      throw new Error('Provide a policy object with at least one Statement.');
    }
    const findings = [];
    const statements = array(policy.Statement).map((statement, index) => {
      const label = 'Statement ' + (index + 1);
      if (!object(statement) || !['Allow', 'Deny'].includes(statement.Effect)) {
        throw new Error(label + ' requires an Allow or Deny effect.');
      }
      function elements(key, inverse, optional = false) {
        if (own(statement, key) && own(statement, inverse)) throw new Error(label + ' cannot combine ' + key + ' and ' + inverse + '.');
        const field = own(statement, inverse) ? inverse : key;
        if (optional && !own(statement, field)) return { field, values: [] };
        const values = array(statement[field]);
        if (!values.length || values.some(value => typeof value !== 'string' || !value.trim())) {
          throw new Error(label + ' requires a non-empty ' + field + ' string or array.');
        }
        return { field, values };
      }
      const action = elements('Action', 'NotAction');
      if (action.values.some(value => !/^(\*|[\w*?-]+:[\w*?-]+)$/.test(value))) throw new Error(label + ' has an invalid action pattern.');
      if (own(statement, 'Principal') && own(statement, 'NotPrincipal')) throw new Error(label + ' cannot combine Principal and NotPrincipal.');
      const principalField = own(statement, 'NotPrincipal') ? 'NotPrincipal' : 'Principal';
      const principal = statement[principalField];
      const trust = Boolean(principal && action.values.every(value => /^sts:assumerole/i.test(value)));
      const resource = elements('Resource', 'NotResource', trust);
      const condition = statement.Condition;
      if (own(statement, 'Condition') && (!object(condition) || !Object.keys(condition).length)) {
        throw new Error(label + ' requires a non-empty Condition object.');
      }
      const unmatched = [];
      const matches = new Set();
      for (const value of action.values) {
        if (!wild(value)) {
          matches.add(value.toLowerCase());
          if (!known.has(value.toLowerCase())) unmatched.push(value);
          continue;
        }
        const pattern = glob(value === '*:*' ? '*' : value);
        let matched = false;
        for (const [name] of catalog) {
          if (pattern.test(name)) {
            matches.add(name.toLowerCase());
            matched = true;
          }
        }
        if (!matched) unmatched.push(value);
      }
      const actions = [...(action.field === 'NotAction' ? [...known.keys()].filter(name => !matches.has(name)) : matches)].sort();
      const result = { index, sid: typeof statement.Sid === 'string' ? statement.Sid : label, effect: statement.Effect, action, resource, principalField, principal, condition, actions };
      const add = (code, title, weight, recommendation) => findings.push({ code, title, weight, recommendation, index });
      if (unmatched.length) add('catalog', 'Unverified actions: ' + unmatched.join(', '), 0, 'Check the spelling and the AWS Service Authorization Reference.');
      if (result.effect === 'Allow') {
        const allResources = resource.values.includes('*');
        const allActions = action.values.some(value => value === '*' || value === '*:*');
        if (allActions && allResources && action.field === 'Action') add('admin', 'All actions on all resources', condition ? 65 : 100, 'Replace blanket access with the exact actions and resources the workload requires.');
        if (action.values.some(wild)) add('action', 'Action wildcard', 20, 'List only actions confirmed by workload requirements or action usage records.');
        if (action.field === 'NotAction') add('not-action', 'Allow uses NotAction', 35, 'Convert the exclusion list to an explicit allow list where possible.');
        if (resource.field === 'NotResource') add('not-resource', 'Allow uses NotResource', 30, 'Identify and explicitly list the approved resources.');
        if (allResources && !condition && actions.some(name => known.get(name) !== false)) add('resource', 'Unrestricted resource scope', 15, 'Scope supported actions to approved ARNs. Separate actions that require Resource: "*".');
        if (actions.some(name => permissionManagement.test(name))) add('iam', 'Sensitive IAM permissions', 30, 'Remove unused IAM access and restrict retained actions to approved IAM resources and applicable conditions.');
        if (actions.some(name => sensitiveRead.test(name)) && (allResources || resource.field === 'NotResource')) add('data', 'Broad sensitive data access', 20, 'Limit data access to the workload’s approved buckets, secrets, keys, or tables.');
        if (principal === '*' || (object(principal) && array(principal.AWS).includes('*'))) add('principal', 'Wildcard principal', condition ? 25 : 45, 'Specify trusted principals and validate any conditions that limit access.');
      }
      return result;
    });
    const weights = new Map();
    for (const finding of findings) weights.set(finding.code, Math.max(finding.weight, weights.get(finding.code) || 0));
    const score = Math.min(100, [...weights.values()].reduce((total, weight) => total + weight, 0));
    const allowed = new Set(statements.filter(row => row.effect === 'Allow').flatMap(row => row.actions));
    return { statements, findings, score, allowed: [...allowed].sort() };
  }

  function compare(before, after) {
    function rules(report) {
      return new Set(report.statements.map(row => JSON.stringify(stable({
        Effect: row.effect,
        [row.action.field]: [...new Set(row.action.values.map(value => value.toLowerCase()))],
        ...(row.resource.values.length && { [row.resource.field]: [...new Set(row.resource.values)] }),
        ...(row.principal !== undefined && { [row.principalField]: row.principal }),
        ...(row.condition && { Condition: row.condition }),
      }))));
    }
    const difference = (left, right) => [...left].filter(value => !right.has(value));
    const oldActions = new Set(before.allowed);
    const newActions = new Set(after.allowed);
    const oldRules = rules(before);
    const newRules = rules(after);
    return {
      added: difference(newActions, oldActions),
      removed: difference(oldActions, newActions),
      addedRules: difference(newRules, oldRules).map(JSON.parse),
      removedRules: difference(oldRules, newRules).map(JSON.parse),
      scoreDelta: after.score - before.score,
    };
  }

  globalThis.AccessLens = { analyze, compare };
})();
