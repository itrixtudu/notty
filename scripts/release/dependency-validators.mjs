import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// These policies deliberately retain the existing acceptance rules. A refactor
// must not silently widen generator provenance or tighten release validation.
export const validationPolicies = Object.freeze(['release-audit', 'lock-generation']);

function assertPolicy(policy) {
  if (!validationPolicies.includes(policy)) throw new Error(`unknown validation policy: ${policy}`);
}

function normalized(value) {
  if (Array.isArray(value)) return value.map(normalized);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value).sort().map((key) => [key, normalized(value[key])]),
    );
  }
  return value;
}

function equal(left, right) {
  return JSON.stringify(normalized(left)) === JSON.stringify(normalized(right));
}

function normalizedBins(value) {
  return Object.fromEntries(
    Object.entries(value ?? {}).map(([name, target]) => [
      name,
      String(target).replace(/^\.\//, ''),
    ]),
  );
}

export function validateLockSources(lock, policy) {
  assertPolicy(policy);
  const errors = [];
  if (policy === 'release-audit') {
    for (const [packagePath, entry] of Object.entries(lock.packages ?? {})) {
      if (!packagePath || entry.link === true) continue;
      if (typeof entry.resolved !== 'string' ||
          !entry.resolved.startsWith('https://registry.npmjs.org/')) {
        errors.push(`${packagePath}: unapproved resolved URL ${entry.resolved ?? '<missing>'}`);
      }
      if (typeof entry.integrity !== 'string' || !entry.integrity.startsWith('sha512-')) {
        errors.push(`${packagePath}: missing sha512 integrity`);
      }
    }
    return errors;
  }
  const packageEntries = Object.entries(lock?.packages ?? {});
  if (packageEntries.length < 2) {
    errors.push('package-lock.json contains no resolved dependency packages');
  }
  for (const [packagePath, entry] of packageEntries) {
    if (!packagePath) continue;
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      errors.push(`${packagePath}: package record is not an object`);
      continue;
    }
    if (entry.link === true) {
      errors.push(`${packagePath}: link records are not allowed in the release lockfile`);
      continue;
    }
    if (typeof entry.resolved !== 'string') {
      errors.push(`${packagePath}: missing resolved URL`);
    } else {
      try {
        const resolved = new URL(entry.resolved);
        if (resolved.protocol !== 'https:' ||
            resolved.hostname !== 'registry.npmjs.org' ||
            resolved.port || resolved.username || resolved.password) {
          errors.push(`${packagePath}: unapproved resolved URL ${entry.resolved}`);
        }
      } catch {
        errors.push(`${packagePath}: invalid resolved URL ${entry.resolved}`);
      }
    }
    if (typeof entry.integrity !== 'string' ||
        !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(entry.integrity)) {
      errors.push(`${packagePath}: missing or invalid sha512 integrity`);
    }
  }

  return errors;
}

export function validateManifestAndLock(manifest, lock, policy) {
  assertPolicy(policy);
  const errors = [];
  if (policy === 'release-audit') {
    if (!manifest.name || !manifest.version) {
      errors.push('package.json must contain non-empty name and version fields');
    }
    if (lock.name !== manifest.name || lock.version !== manifest.version) {
      errors.push(
        `package-lock root ${lock.name}@${lock.version} does not match ` +
        `package.json ${manifest.name}@${manifest.version}`
      );
    }
    const lockRoot = lock.packages?.[''];
    if (!lockRoot || lockRoot.name !== manifest.name || lockRoot.version !== manifest.version) {
      errors.push('package-lock packages[""] metadata does not match package.json');
    }
    if (manifest.private !== true && !manifest.publishConfig) {
      errors.push('package is publishable but has no reviewed publishConfig; set private=true ' +
        'when npm publication is not intended');
    }
    return errors;
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    errors.push('package.json root must be an object');
  }
  if (typeof manifest?.name !== 'string' || !manifest.name ||
      typeof manifest?.version !== 'string' || !manifest.version) {
    errors.push('package.json must contain non-empty name and version fields');
  }
  if (lock?.lockfileVersion !== 3) {
    errors.push(`expected lockfileVersion 3, received ${lock?.lockfileVersion ?? '<missing>'}`);
  }
  if (lock?.requires !== true) {
    errors.push('package-lock.json must set requires=true');
  }
  if (lock?.name !== manifest?.name || lock?.version !== manifest?.version) {
    errors.push('package-lock root identity does not match package.json');
  }

  const root = lock?.packages?.[''];
  if (!root || typeof root !== 'object') {
    errors.push('package-lock.json is missing packages[""]');
  } else {
    if (root.name !== manifest.name || root.version !== manifest.version) {
      errors.push('packages[""] identity does not match package.json');
    }
    if ((root.license ?? null) !== (manifest.license ?? null)) {
      errors.push('packages[""] license does not match package.json');
    }
    for (const field of [
      'dependencies',
      'devDependencies',
      'optionalDependencies',
      'peerDependencies',
    ]) {
      if (!equal(root[field] ?? {}, manifest[field] ?? {})) {
        errors.push(`packages[""] ${field} does not match package.json`);
      }
    }
    if (!equal(normalizedBins(root.bin), normalizedBins(manifest.bin))) {
      errors.push('packages[""] bin metadata does not match package.json');
    }
  }

  return [...errors, ...validateLockSources(lock, policy)];
}

export function evaluateAuditReport(report, npmStatus) {
  const counts = report.metadata?.vulnerabilities;
  if (!counts || typeof counts.total !== 'number') {
    return { ok: false, missingTotals: true, error: report.error?.summary ?? report.error?.detail };
  }
  const findings = Object.entries(report.vulnerabilities ?? {}).map(([name, item]) => ({
    name,
    severity: item.severity ?? 'unknown',
    direct: item.isDirect === true,
  }));
  return { ok: npmStatus === 0 && counts.total === 0, npmStatus, vulnerabilities: counts, findings };
}

function printErrors(errors, prefix) {
  for (const error of errors.slice(0, 50)) console.error(`${prefix}: ${error}`);
  if (errors.length > 50) console.error(`${prefix}: ${errors.length - 50} more errors`);
  return errors.length ? 1 : 0;
}

function readJson(filename, label) {
  try {
    return JSON.parse(fs.readFileSync(filename, 'utf8'));
  } catch (error) {
    throw new Error(`${label} is not valid JSON: ${error.message}`);
  }
}

export function main(args) {
  const [command, policy, first, second] = args;
  assertPolicy(policy);
  if (command === 'lock-sources') {
    const errors = validateLockSources(readJson(first, 'package-lock.json'), policy);
    if (errors.length) return printErrors(errors, 'lockfile');
    console.log('lockfile sources: HTTPS registry.npmjs.org with sha512 integrity');
    return 0;
  }
  if (command === 'metadata') {
    const manifest = readJson(first, 'package.json');
    const lock = readJson(second, 'package-lock.json');
    const errors = validateManifestAndLock(manifest, lock, policy);
    if (policy === 'release-audit') {
      console.log(JSON.stringify({ name: manifest.name, version: manifest.version,
        license: manifest.license ?? null, private: manifest.private === true }, null, 2));
    }
    if (errors.length) return printErrors(errors, policy === 'release-audit' ? 'metadata' : 'lockfile');
    if (policy === 'lock-generation') {
      console.error(`lockfile validated: ${Object.entries(lock.packages ?? {}).length - 1} dependency records`);
    }
    return 0;
  }
  if (command === 'advisories') {
    let report;
    try {
      report = JSON.parse(fs.readFileSync(first, 'utf8'));
    } catch (error) {
      console.error(`invalid npm audit ${policy === 'release-audit' ? 'JSON' : 'response'}: ${error.message}`);
      return 1;
    }
    const result = evaluateAuditReport(report, Number(second));
    if (result.missingTotals) {
      const message = result.error ?? (policy === 'release-audit' ? 'missing vulnerability totals' : 'missing totals');
      console.error(`npm audit did not return ${policy === 'release-audit' ? 'a vulnerability report' : 'vulnerability totals'}: ${message}`);
      return 1;
    }
    const { npmStatus, vulnerabilities, findings } = result;
    if (policy === 'release-audit') {
      console.log(JSON.stringify({ npmStatus, vulnerabilities, findings }, null, 2));
    } else {
      console.error(JSON.stringify({ npmStatus, vulnerabilities }, null, 2));
      if (!result.ok) {
        for (const finding of findings) console.error(`advisory: ${finding.name} severity=${finding.severity}`);
      }
    }
    return result.ok ? 0 : 1;
  }
  throw new Error(`unknown validation command: ${command}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
