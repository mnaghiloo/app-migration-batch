import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';

const roles = ['coverage', 'recovery', 'operation'];
const idPattern = /^[a-z][a-z0-9-]{0,79}$/;
const shaPattern = /^[0-9a-f]{64}$/;
export const digest = data => createHash('sha256').update(data).digest('hex');

function requireValue(condition, message) {
  if (!condition) throw Error(message);
}
function uniqueIds(ids) {
  return ids.length > 0 && ids.every(id => typeof id === 'string' && idPattern.test(id)) &&
    new Set(ids).size === ids.length;
}
function hasText(value) { return typeof value === 'string' && Boolean(value.trim()); }
function valueAt(document, fields) {
  let value = document;
  for (const field of fields) {
    if (!value || typeof value !== 'object' || !Object.hasOwn(value, field)) return undefined;
    value = value[field];
  }
  return value;
}

// Only the agent's explicitly selected, sanitized receipts belong in this directory.
async function readFile(folder, name) {
  const full = path.join(folder, name);
  const info = await fs.lstat(full);
  const normalize = p => process.platform === 'win32' ? p.toLowerCase() : p;
  requireValue(info.isFile() && info.nlink === 1 && normalize(await fs.realpath(full)) === normalize(full),
    'پروندهٔ ورودی باید یک فایل عادی در پوشهٔ رسیدها باشد.');
  return fs.readFile(full);
}
const decode = bytes => JSON.parse(bytes.toString('utf8').replace(/^\uFEFF/, ''));

export async function inspectRun(folder, scopeHash) {
  folder = await fs.realpath(folder);
  const scopeBytes = await readFile(folder, 'scope.json');
  requireValue(shaPattern.test(scopeHash) && digest(scopeBytes) === scopeHash, 'دامنه با مرجع اولیه تفاوت دارد.');
  const scope = decode(scopeBytes);
  const state = decode(await readFile(folder, 'state.json'));
  requireValue(hasText(scope.candidate) && typeof scope.run === 'string' && idPattern.test(scope.run) && state.run === scope.run &&
    state.candidate === scope.candidate && state.scope === scopeHash, 'شناسهٔ اجرا، نامزد یا دامنه متفاوت است.');
  const checks = scope.checks;
  requireValue(Array.isArray(scope.roots) && uniqueIds(scope.roots) && Array.isArray(checks) &&
    uniqueIds(checks.map(check => check.id)), 'ریشه‌ها یا معیارهای دامنه ناقص‌اند.');
  requireValue(roles.every(role => checks.some(check => check.area === role)) &&
    scope.roots.every(root => checks.some(check => check.area === 'coverage' && check.root === root)),
    'هر ریشه باید معیار پوشش داشته باشد و بازیابی و کارکرد باید بررسی شوند.');
  const receipts = new Map(), pins = [];
  const gaps = [];
  for (const check of checks) {
    requireValue(roles.includes(check.area) && (check.area !== 'coverage' || scope.roots.includes(check.root)) &&
      Array.isArray(check.tests) && check.tests.length > 0, 'معیار بدون آزمون یا ریشهٔ معتبر است.');
    const failedTests = [];
    for (const test of check.tests) {
      requireValue(typeof test.receipt === 'string' && idPattern.test(test.receipt) && Array.isArray(test.field) &&
        test.field.length && test.field.every(f => typeof f === 'string' && /^[a-zA-Z0-9_-]+$/.test(f)) &&
        ['boolean','number','string'].includes(typeof test.equals), 'تعریف شاهد آزمون نامعتبر است.');
      if (!receipts.has(test.receipt)) {
        const pin = state.evidence[test.receipt];
        // An explicitly absent receipt leaves a gap. A damaged or substituted receipt is an input error.
        if (pin === null) {
          receipts.set(test.receipt, null);
        } else {
          requireValue(typeof pin === 'string' && shaPattern.test(pin), 'پین شاهد وجود ندارد.');
          const bytes = await readFile(folder, 'evidence-' + test.receipt + '.json');
          requireValue(digest(bytes) === pin, 'محتوای شاهد تغییر کرده است.');
          const doc = decode(bytes);
          const admitted = scope.priorEvidence?.[test.receipt];
          if (admitted !== undefined) {
            requireValue(admitted === pin, 'رسید تاریخی با نسخهٔ پذیرفته‌شده در دامنه متفاوت است.');
          } else {
            requireValue(doc?.run === scope.run && doc.candidate === scope.candidate,
              'رسید این اجرا به نامزد جاری وابسته نیست.');
          }
          receipts.set(test.receipt, doc);
        }
        pins.push([test.receipt, pin]);
      }
      if (valueAt(receipts.get(test.receipt), test.field) !== test.equals) {
        failedTests.push([test.receipt, test.field.join('.')]);
      }
    }
    if (failedTests.length) gaps.push({ check: check.id, failedTests });
  }
  requireValue(Object.keys(state.evidence).length === receipts.size, 'شاهد خارج از دامنه ثبت شده است.');
  requireValue(Object.keys(scope.priorEvidence ?? {}).every(name => receipts.has(name) &&
    shaPattern.test(scope.priorEvidence[name])), 'رسید تاریخی در دامنه نامعتبر است.');
  const next = state.next ?? {};
  const actions = Object.keys(next).sort().map(id => {
    const item = next[id];
    const gap = gaps.find(gap => gap.check === id);
    requireValue(gap && ['work','dependency','decision'].includes(item.kind) &&
      hasText(item.action) && (item.kind === 'work' || (hasText(item.owner) && hasText(item.tried))),
      'برای مورد باز، اقدام، وابستگی و مسیرهای بررسی‌شده را درست ثبت کنید.');
    requireValue(item.kind === 'work' || gap.failedTests.length === 1,
      'معیار چند مانع باز دارد. برای وابستگی بیرونی، آزمون‌های مستقل را جدا کنید.');
    return [id, item.kind, item.action, item.owner ?? '', item.tried ?? ''];
  });
  const fingerprint = digest(JSON.stringify([scopeHash, pins.sort(([a],[b]) => a.localeCompare(b,'en')), actions]));
  const reviews = state.reviews ?? [];
  requireValue(Array.isArray(reviews) && reviews.every(r => roles.includes(r.role) && hasText(r.reviewer) &&
    ['agree','revise'].includes(r.verdict) && hasText(r.finding)), 'بازبینی معتبر نیست.');
  const votes = new Map();
  for (const r of reviews.filter(r => r.fingerprint === fingerprint)) {
    const prior = votes.get(r.role);
    requireValue(!prior || prior.reviewer.trim().toLowerCase() === r.reviewer.trim().toLowerCase(), 'رأی جاری هر حوزه مبهم است.');
    votes.set(r.role, r);
  }
  const current = [...votes.values()];
  requireValue(new Set(current.map(r => r.reviewer.trim().toLowerCase())).size === current.length, 'بازبین‌ها باید مستقل باشند.');
  const pendingReviews = roles.filter(role => !current.some(r => r.role === role && r.verdict === 'agree'));
  const work = gaps.filter(gap => !Object.hasOwn(next, gap.check) || next[gap.check].kind === 'work');
  const external = gaps.filter(gap => !work.includes(gap)).map(gap => ({ ...gap, ...next[gap.check] }));
  const outcome = work.length || pendingReviews.length ? 'continue' : external.length ? 'awaiting-input' : 'accepted';
  return { run: scope.run, candidate: scope.candidate, fingerprint, outcome, totalChecks: checks.length,
    work: work.map(gap => ({ ...gap, action: next[gap.check]?.action })), external, pendingReviews };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { values } = parseArgs({options: { dir: {type:'string'}, 'scope-sha256': {type:'string'} }});
    const result = await inspectRun(values.dir, values['scope-sha256']);
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = {accepted:0, 'awaiting-input':2, continue:3}[result.outcome];
  } catch (error) {
    console.error(error instanceof TypeError || error.code ? 'خواندن یا اعتبارسنجی پروندهٔ اجرا ممکن نشد.' : error.message);
    process.exitCode = 1;
  }
}
