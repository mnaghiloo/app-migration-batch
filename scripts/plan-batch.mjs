import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';

const digest = /^[a-f0-9]{64}$/i;
const reserved = /^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]|conin\$|conout\$)(\.|$)/i;
const protectedName = /^(?:\.git|\.ssh|\.env.*|\.?(?:secrets?|credentials?)(?:\..*)?|providers\.json|client-links.*|dump\.pm2.*|.*\.(?:key|pem|pfx|p12|token|secret))$/i;

export function validatePath(name) {
  if (typeof name !== 'string' || name !== name.normalize('NFC')) throw Error('مسیر نسبی نامعتبر است.');
  const parts = name.split('/');
  for (const part of parts) {
    if (!part || /[\\:<>"|?*\x00-\x1f]/u.test(part) || /[. ]$/u.test(part) || reserved.test(part) || protectedName.test(part))
      throw Error('مسیر برای بازسازی ایمن روی ویندوز معتبر نیست.');
  }
  return parts;
}

function index(doc) {
  const namespace = new Map();
  if (doc?.version !== 1 || doc.complete !== true || typeof doc.app !== 'string' || !/^[a-z0-9][a-z0-9_-]*$/.test(doc.app) ||
      typeof doc.scope !== 'string' || !digest.test(doc.scope) || !Array.isArray(doc.entries)) throw Error('فهرست کامل یا دامنهٔ پین‌شده موجود نیست.');
  const result = new Map();
  for (const entry of doc.entries) {
    const parts = validatePath(entry.path);
    if (entry.kind !== 'dir' && (entry.kind !== 'file' || !Number.isSafeInteger(entry.bytes) ||
        entry.bytes < 0 || typeof entry.sha256 !== 'string' || !digest.test(entry.sha256))) throw Error('نوع، اندازه یا هش عضو نامعتبر است.');
    if (result.has(entry.path)) throw Error('مسیر تکراری است.');
    let prefix = '';
    for (const [i, part] of parts.entries()) {
      prefix = prefix ? prefix + '/' + part : part;
      const key = prefix.toUpperCase();
      const kind = i === parts.length - 1 ? entry.kind : 'dir';
      const prev = namespace.get(key);
      if (prev && (prev.name !== prefix || prev.kind !== kind)) throw Error('نوع یا املای یک مسیر در ویندوز تعارض دارد.');
      namespace.set(key, { name: prefix, kind });
    }
    result.set(entry.path, entry);
  }
  return { entries: result, namespace };
}

function equal(a, b) {
  return a && b && a.kind === b.kind && (a.kind === 'dir' ||
    (a.bytes === b.bytes && a.sha256.toLowerCase() === b.sha256.toLowerCase()));
}

export function planBatch(source, destination, base, mode = 'reconcile') {
  const deIndex = index(source), irIndex = index(destination);
  const origin = deIndex.entries, target = irIndex.entries;
  const common = base === undefined ? new Map() : index(base).entries;
  if (!['reconcile','new','verify'].includes(mode) || (mode !== 'reconcile' && base !== undefined))
    throw Error('حالت مقایسه یا ترکیب آن با پایه نامعتبر است.');
  if (mode === 'new' && target.size) throw Error('مقصد تازه باید واقعاً خالی باشد.');
  for (const doc of [destination, ...(base === undefined ? [] : [base])]) {
    if (source.app !== doc.app || source.scope !== doc.scope) throw Error('سامانه یا دامنهٔ فهرست‌ها متفاوت است.');
  }
  if (!origin.size) throw Error('فهرست مبدأ خالی است.');
  const actions = { reuse: [], receive: [], keepDestination: [], conflict: [] };
  const divergent = new Set();
  for (const [key, a] of deIndex.namespace) {
    const b = irIndex.namespace.get(key);
    if (b && (a.name !== b.name || a.kind !== b.kind)) divergent.add(key);
  }
  let transferBytes = 0;
  let reusedBytes = 0;
  for (const name of [...new Set([...origin.keys(), ...target.keys()])].sort()) {
    const de = origin.get(name), ir = target.get(name), old = common.get(name);
    let prefix = '';
    const underCollision = name.split('/').some(part => {
      prefix = prefix ? prefix + '/' + part : part;
      return divergent.has(prefix.toUpperCase());
    });
    if (underCollision || (mode === 'reconcile' && base === undefined && (!de || !ir))) {
      actions.conflict.push(name);
    } else if (equal(de, ir)) {
      actions.reuse.push(name);
      reusedBytes += de.kind === 'file' ? de.bytes : 0;
    } else if (old && (!de || !ir)) {
      actions.conflict.push(name);
    } else if (de && (!ir || equal(ir, old))) {
      actions.receive.push(name);
      transferBytes += de.kind === 'file' ? de.bytes : 0;
    } else if (ir && (!de || equal(de, old))) {
      actions.keepDestination.push(name);
    } else {
      actions.conflict.push(name);
    }
  }
  return { app: source.app, scope: source.scope, mode, transferBytes, reusedBytes, ...actions };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { values } = parseArgs({ options: {
      source: { type: 'string' }, destination: { type: 'string' }, base: { type: 'string' }, mode: { type: 'string' }, summary: { type: 'boolean' },
    } });
    const read = (file, label) => {
      try { return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); }
      catch { throw Error('خواندن فهرست معتبر برای ' + label + ' ممکن نشد.'); }
    };
    const plan = planBatch(read(values.source,'مبدأ'), read(values.destination,'مقصد'),
      values.base ? read(values.base,'پایه') : undefined, values.mode);
    const out = values.summary ? { ...plan, ...Object.fromEntries(['reuse','receive','keepDestination','conflict']
      .map(key => [key, plan[key].length])) } : plan;
    console.log(JSON.stringify(out, null, 2));
    if (plan.conflict.length || (plan.mode === 'verify' && (plan.receive.length || plan.keepDestination.length))) process.exitCode = 2;
  } catch (error) {
    console.error(error.code || error instanceof TypeError ? 'ورودی یا گزینهٔ فراخوانی نامعتبر است.' : error.message);
    process.exitCode = 1;
  }
}
