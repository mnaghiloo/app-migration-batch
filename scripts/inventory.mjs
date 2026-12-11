import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import { validatePath } from './plan-batch.mjs';

const decode = bytes => JSON.parse(bytes.toString('utf8').replace(/^\uFEFF/, ''));
const missing = error => error?.code === 'ENOENT';
const key = name => process.platform === 'win32' ? name.toUpperCase() : name;

async function checkedRoot(root) {
  if (typeof root !== 'string' || !path.isAbsolute(root)) throw Error('ریشه باید مسیر مطلق باشد.');
  const absolute = path.resolve(root);
  if (absolute === path.parse(absolute).root) throw Error('انتخاب ریشهٔ کل دیسک مجاز نیست.');
  const actual = await fs.realpath(absolute);
  if (key(actual) !== key(absolute) || !(await fs.lstat(actual)).isDirectory()) throw Error('ریشه باید پوشهٔ واقعی و مستقل باشد.');
  return actual;
}

async function observe(root, relative, kind) {
  const parts = validatePath(relative);
  let file = root;
  for (const [i, part] of parts.entries()) {
    file = path.join(file, part);
    let st;
    try { st = await fs.lstat(file, { bigint: true }); }
    catch (error) { if (missing(error)) return; throw error; }
    if (st.isSymbolicLink() || key(await fs.realpath(file)) !== key(file)) throw Error('مسیر پیوندی است.');
    if (i < parts.length - 1 || kind === 'dir') {
      if (!st.isDirectory()) throw Error('نوع مسیر تغییر کرده است.');
      continue;
    }
    if (!st.isFile() || st.nlink !== 1n) throw Error('نوع فایل یا تعداد پیوند مجاز نیست.');
    const fd = await fs.open(file, 'r');
    try {
      const match = other => st.ino === other.ino && st.size === other.size &&
        st.ctimeNs === other.ctimeNs && st.mtimeNs === other.mtimeNs && other.nlink === 1n;
      const opened = await fd.stat({ bigint: true });
      // On Windows lstat can report zero for dev while fstat returns the volume serial.
      if (!match(opened) || (st.dev !== opened.dev && !(process.platform === 'win32' && st.dev === 0n)))
        throw Error('فایل هنگام بازکردن تغییر کرد.');
      const hash = createHash('sha256');
      let bytes = 0;
      for await (const chunk of fd.createReadStream({ autoClose: false })) { hash.update(chunk); bytes += chunk.length; }
      const after = await fs.lstat(file, { bigint: true });
      if (st.dev !== after.dev || !match(after) || !match(await fd.stat({bigint:true})) || BigInt(bytes) !== st.size)
        throw Error('فایل هنگام خواندن تغییر کرد.');
      return { kind, bytes, sha256: hash.digest('hex') };
    } finally { await fd.close(); }
  }
  return { kind: 'dir' };
}

export async function inventory(scopeBytes, locations, { requireAll = false, exact = false, checkPins = false } = {}) {
  const spec = decode(scopeBytes);
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(spec.app) || !Array.isArray(spec.entries) || !spec.entries.length)
    throw Error('فهرست دامنه نامعتبر است.');
  const roots = new Map(), usedOverrides = new Set(), seen = new Set(), physical = new Set(), parents = new Set(), entries = [];
  const overrides = locations.relative ?? {};
  for (const e of spec.entries) {
    const [alias, ...parts] = validatePath(e.path);
    if (!parts.length || !['file','dir'].includes(e.kind) || seen.has(e.path.toUpperCase())) throw Error('عضو دامنه نامعتبر یا تکراری است.');
    seen.add(e.path.toUpperCase());
    if (!Object.hasOwn(locations.roots,alias)) throw Error('ریشهٔ گروه معرفی نشده است.');
    if (!roots.has(alias)) roots.set(alias,await checkedRoot(locations.roots[alias]));
    const relative = Object.hasOwn(overrides,e.path) ? overrides[e.path] : parts.join('/');
    if (Object.hasOwn(overrides,e.path)) usedOverrides.add(e.path);
    validatePath(relative);
    const target = key(path.join(roots.get(alias),relative));
    if (physical.has(target)) throw Error('دو عضو به یک فایل فیزیکی اشاره می‌کنند.');
    physical.add(target);
    for (let parent = path.dirname(target); parent !== key(roots.get(alias)); parent = path.dirname(parent)) {
      if (parent === path.dirname(parent)) throw Error('مسیر بیرون از ریشه است.');
      parents.add(parent);
    }
    if (checkPins && e.kind === 'file' && (typeof e.expectedSha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(e.expectedSha256)))
      throw Error('اثر انگشت مرجع برای این نسخه موجود نیست.');
    const row = await observe(roots.get(alias),relative,e.kind);
    if (checkPins && row?.kind === 'file' && row.sha256 !== e.expectedSha256.toLowerCase())
      throw Error('محتوا با نسخهٔ مرجع انتخاب‌شده متفاوت است.');
    if (row) entries.push({path:e.path,...row});
    else if (requireAll || exact || checkPins) throw Error('عضو مورد انتظار در ریشهٔ معتبر موجود نیست.');
  }
  if (Object.keys(locations.roots).length !== roots.size || Object.keys(overrides).length !== usedOverrides.size)
    throw Error('نگاشت ریشه یا مسیر خارج از فهرست مجاز است.');
  async function checkChildren(folder) {
    for (const entry of await fs.readdir(folder,{withFileTypes:true})) {
      const child = path.join(folder,entry.name);
      if ((!physical.has(key(child)) && !parents.has(key(child))) || entry.isSymbolicLink())
        throw Error('عضو اضافی یا پیوند در نسخهٔ مستقل یافت شد.');
      if (entry.isDirectory()) await checkChildren(child);
    }
  }
  if (exact) for (const root of new Set(roots.values())) await checkChildren(root);
  return {version:1, app:spec.app, scope:createHash('sha256').update(scopeBytes).digest('hex'), complete:true, entries};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { values } = parseArgs({options:{scope:{type:'string'},locations:{type:'string'},out:{type:'string'},'require-all':{type:'boolean'},exact:{type:'boolean'},'check-pins':{type:'boolean'}}});
    const result = await inventory(await fs.readFile(values.scope),decode(await fs.readFile(values.locations)),
      {requireAll:values['require-all'],exact:values.exact,checkPins:values['check-pins']});
    await fs.writeFile(values.out,JSON.stringify(result),{flag:'wx',mode:0o600});
    console.log(JSON.stringify({entries:result.entries.length,scope:result.scope}));
  } catch {
    console.error('ممیزی کامل نشد. دسترسی، ثبات ورودی، محدوده و تازه‌بودن مسیر خروجی را بررسی کنید.');
    process.exitCode = 1;
  }
}
