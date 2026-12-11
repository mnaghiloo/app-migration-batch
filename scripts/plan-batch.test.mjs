import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { planBatch } from './plan-batch.mjs';

const hash = data => createHash('sha256').update(data).digest('hex');
const file = (name, data) => ({ path: name, kind: 'file', bytes: Buffer.byteLength(data), sha256: hash(data) });
const dir = name => ({ path: name, kind: 'dir' });
const doc = (...entries) => ({ version: 1, app: 'demo', scope: hash('demo-roots-v1'), complete: true, entries });
const f = data => file('work/map', data);
const compare = (de, ir, base) => planBatch(doc(...de), doc(...ir), base && doc(...base));
const clean = result => result.conflict.length + result.receive.length + result.keepDestination.length === 0;

test('تشخیص هر دو جهت تغییر و تعارض با محتوای هم‌اندازه', () => {
  const prior = [f('0')];
  assert.deepEqual(compare([f('1')], prior, prior).receive, ['work/map']);
  assert.deepEqual(compare(prior, [f('1')], prior).keepDestination, ['work/map']);
  assert.deepEqual(compare([f('1')], [f('2')], prior).conflict, ['work/map']);
  assert.deepEqual(compare([f('1')], [f('2')]).conflict, ['work/map']);
  assert.ok(clean(compare([f('0')], prior)));
});

test('حذف یک‌طرفه، پوشهٔ خالی و فایل اختصاصی مقصد', () => {
  const old = [f('0')], other = dir('empty');
  assert.deepEqual(compare([other], old, old).conflict, ['work/map']);
  assert.deepEqual(compare(old, [], old).conflict, ['work/map']);
  const p = compare([other], old, []);
  assert.deepEqual(p.keepDestination, ['work/map']);
  assert.deepEqual(p.receive, ['empty']);
  assert.equal(p.transferBytes, 0);
});

test('ورودی ناقص، محدودهٔ متفاوت و نام خطرناک رد می‌شود', () => {
  const good = doc(f('0'));
  for (const bad of [doc(), { ...good, complete: false }, { ...good, app: 'another' },
    { ...good, scope: hash('other') }, doc({ ...f('0'), sha256: '' }), doc(f('0'), f('0'))]) {
    assert.throws(() => planBatch(bad, good));
  }
  for (const name of ['../oops','a\\b','x:ads','A/CON.txt','a/.env','sub/.git/config','key.pem']) {
    assert.throws(() => planBatch(doc(file(name,'x')), good));
  }
  assert.throws(() => compare([dir('Work'),f('0')], []));
  assert.deepEqual(compare([dir('Work')], [f('0')]).conflict,['Work','work/map']);
  assert.deepEqual(compare([file('work','x')], [f('0')]).conflict,['work','work/map']);
});

test('حذف عمدی بدون پایه و تغییر نوع مسیر در پایهٔ قدیمی', () => {
  const current = [dir('work'), f('0')];
  assert.deepEqual(compare([f('0')], []).conflict, ['work/map']);
  assert.deepEqual(compare([dir('empty')], [f('0')]).conflict, ['empty','work/map']);
  assert.ok(clean(compare(current,current,[file('work','old')])));
  assert.deepEqual(planBatch(doc(f('0')),doc(),undefined,'new').receive,['work/map']);
  assert.throws(() => planBatch(doc(f('0')),doc(dir('existing')),undefined,'new'));
});

test('خطای فهرست گمشده مسیر خصوصی را نمایش نمی‌دهد', () => {
  const cli = fileURLToPath(new URL('./plan-batch.mjs', import.meta.url));
  const r = spawnSync(process.execPath,[cli,'--source','PRIVATE-PATH/not-present.json','--summary'],{encoding:'utf8'});
  assert.equal(r.status,1);
  assert.match(r.stderr,/مبدأ/);
  assert.doesNotMatch(r.stderr,/PRIVATE-PATH/);
});

function inventory(root) {
  const rows = [];
  function walk(rel) {
    for (const entry of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const name = rel ? rel + '/' + entry.name : entry.name;
      if (entry.isDirectory()) { rows.push(dir(name)); walk(name); }
      else { assert.ok(entry.isFile()); rows.push(file(name, fs.readFileSync(path.join(root, name)))); }
    }
  }
  walk('');
  return doc(...rows);
}

test('انتقال بسته‌ای محلی، قطع، ادامه، و تطبیق مستقل نامزد', () => {
  const parent = fs.realpathSync(os.tmpdir());
  const tmp = fs.mkdtempSync(path.join(parent, 'batch-transfer-test-'));
  const de = path.join(tmp, 'de'), ir = path.join(tmp, 'ir');
  const python = process.env.BATCH_TEST_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const run = (script, archive, cwd, names = []) => {
    const r = spawnSync(python, ['-X','utf8','-c',script,archive], { cwd, input: JSON.stringify(names) });
    assert.equal(r.status, 0, String(r.stderr));
  };
  try {
    for (const root of [de,ir]) {
      fs.mkdirSync(path.join(root,'maps'), { recursive: true });
      fs.writeFileSync(path.join(root,'maps','common'), 'keep');
    }
    fs.mkdirSync(path.join(de,'empty'));
    fs.writeFileSync(path.join(de,'maps','.index'), '');
    fs.writeFileSync(path.join(ir,'local-only'), 'new on target');
    for (let i=0; i<128; i++) fs.writeFileSync(path.join(de,'maps','نقشه '+i), 'data-'+i);
    const source = inventory(de), target = inventory(ir);
    const common = doc(...target.entries.filter(e => e.path !== 'local-only'));
    const p = planBatch(source, target, common);
    assert.deepEqual(p.keepDestination, ['local-only']);
    const expected = doc(...source.entries, ...target.entries.filter(e => p.keepDestination.includes(e.path)));
    const chunks = [p.receive.slice(0,64), p.receive.slice(64)];
    const archive = i => path.join(tmp, 'batch-'+i+'.tar');
    const delivered = i => path.join(tmp, 'received-'+i+'.tar');
    for (const [i, names] of chunks.entries()) {
      run('import json,sys,tarfile\nwith tarfile.open(sys.argv[1],"w") as out:\n for n in json.load(sys.stdin): out.add(n,arcname=n,recursive=False)',archive(i),de,names);
    }
    fs.copyFileSync(archive(0), delivered(0));
    fs.writeFileSync(delivered(1),'interrupted');
    let sent = 0;
    for (const i of chunks.keys()) {
      const complete = hash(fs.readFileSync(archive(i)));
      if (hash(fs.readFileSync(delivered(i))) !== complete) {
        fs.copyFileSync(archive(i),delivered(i)); sent += fs.statSync(archive(i)).size;
      }
      assert.equal(hash(fs.readFileSync(delivered(i))), complete);
      run('import sys,tarfile\nwith tarfile.open(sys.argv[1]) as src: src.extractall(filter="data")',delivered(i),ir);
    }
    assert.equal(sent, fs.statSync(archive(1)).size);
    assert.ok(clean(planBatch(expected,inventory(ir),undefined,'verify')));
    fs.writeFileSync(path.join(ir,'maps','نقشه 0'),'data-X');
    assert.ok(!clean(planBatch(expected,inventory(ir),undefined,'verify')));
  } finally {
    const verified = fs.realpathSync(tmp);
    assert.equal(path.dirname(verified), parent);
    assert.ok(path.basename(verified).startsWith('batch-transfer-test-'));
    fs.rmSync(verified,{ recursive:true, force:true });
  }
});
