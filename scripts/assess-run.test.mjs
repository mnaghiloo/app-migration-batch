import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { digest, inspectRun } from './assess-run.mjs';

async function fixture(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'migration-run-'));
  t.after(() => fs.rm(dir, {recursive:true, force:true}));
  const write = async (name, value) => {
    const bytes = JSON.stringify(value);
    await fs.writeFile(path.join(dir, name + '.json'), bytes);
    return digest(bytes);
  };
  const roles = ['coverage', 'recovery', 'operation'];
  const scope = {run:'trial',candidate:'reviewed-tree',roots:['maps'],
    checks:roles.map(area => ({id:area, area, ...(area === 'coverage' ? {root:'maps'} : {}),
      tests:[{receipt:area,field:['result'],equals:true}]}))};
  const pin = await write('scope',scope);
  const state = {run:scope.run,candidate:scope.candidate,scope:pin,evidence:{},next:{},reviews:[]};
  const evidence = async (area,value) => {
    state.evidence[area] = await write('evidence-'+area,{run:scope.run,candidate:scope.candidate,result:value});
  };
  for (const role of roles) await evidence(role,true);
  async function check() { await write('state',state); return inspectRun(dir,pin); }
  async function review() {
    const {fingerprint} = await check();
    state.reviews = roles.map(role => ({role, reviewer:'tester-'+role, verdict:'agree', fingerprint, finding:'شاهد بازخوانی شد.'}));
  }
  return {dir,write,scope,state,pin,evidence,check,review};
}

test('پذیرش کل دامنه به سه بازبینی مستقل روی همان شواهد نیاز دارد', async t => {
  const f=await fixture(t);
  assert.equal((await f.check()).pendingReviews.length,3);
  await f.review();
  assert.equal((await f.check()).outcome,'accepted');
  f.state.reviews[2].reviewer=f.state.reviews[0].reviewer;
  await assert.rejects(f.check,/مستقل/);
});

test('کار مجاز با وجود تصمیم بیرونی ادامه می‌یابد و تغییر شاهد، رأی قبلی را بی‌اعتبار می‌کند',async t=>{
  const f=await fixture(t);
  await f.evidence('coverage',false);
  await f.evidence('operation',false);
  f.state.next.operation={kind:'dependency',action:'اجرای ورود آزمایشی',owner:'مسئول هویت',tried:'نسخهٔ توسعه و هویت آزمایشی بررسی شد'};
  await f.review();
  const first=await f.check();
  assert.equal(first.outcome,'continue');
  assert.deepEqual(first.work.map(v=>v.check),['coverage']);
  await f.evidence('coverage',true);
  assert.equal((await f.check()).pendingReviews.length,3);
  await f.review();
  assert.equal((await f.check()).outcome,'awaiting-input');
  f.state.next.operation.action='بازیابی ماژول از منبع تأییدشده';
  assert.equal((await f.check()).pendingReviews.length,3);
});

test('شاهد مفقود، دامنهٔ عوض‌شده، رسید ناسازگار و پوشش ناقص مانع پذیرش‌اند', async t=>{
  const f=await fixture(t);
  f.state.evidence.operation=null;
  assert.equal((await f.check()).work[0].check,'operation');
  await f.write('evidence-coverage',{result:false});
  await assert.rejects(f.check,/محتوای شاهد/);
  await f.evidence('coverage',true);
  f.scope.roots.push('uploads');
  const pin=await f.write('scope',f.scope);
  await assert.rejects(f.check,/دامنه/);
  f.state.scope=pin;
  await f.write('state',f.state);
  await assert.rejects(inspectRun(f.dir,pin),/هر ریشه/);
});

test('اصلاح خواسته‌شدهٔ بازبین و تصمیم بدون مسیر بررسی‌شده گیت را باز نمی‌کنند',async t=>{
  const f=await fixture(t);
  await f.review();
  f.state.reviews[1].verdict='revise';
  assert.deepEqual((await f.check()).pendingReviews,['recovery']);
  f.state.reviews.push({...f.state.reviews[1],verdict:'agree',finding:'اصلاح و بازخوانی شد.'});
  assert.equal((await f.check()).outcome,'accepted');
  await f.evidence('operation',false);
  f.state.next.operation={kind:'decision',action:'انتخاب نسخه'};
  await assert.rejects(f.check,/اقدام/);
});

test('رسید قدیمی با تغییر پین در دفتر جاری به نامزد تازه منتقل نمی‌شود',async t=>{
  const f=await fixture(t);
  const old=await f.write('evidence-operation',{run:'old',candidate:'old-snapshot',result:true});
  f.state.evidence.operation=old;
  await assert.rejects(f.check,/نامزد جاری/);
  f.scope.priorEvidence={operation:old};
  f.state.scope=await f.write('scope',f.scope);
  await f.write('state',f.state);
  assert.equal((await inspectRun(f.dir,f.state.scope)).pendingReviews.length,3);
});

test('یک تصمیم بیرونی دو آزمون مستقلِ حل‌نشده را متوقف نمی‌کند',async t=>{
  const f=await fixture(t);
  f.scope.checks[2].tests.push({receipt:'operation',field:['exported'],equals:true});
  await f.evidence('operation',false);
  f.state.scope=await f.write('scope',f.scope);
  f.state.next.operation={kind:'decision',action:'انتخاب حساب آزمایش',owner:'مالک',tried:'ورود مجاز بررسی شد'};
  await f.write('state',f.state);
  await assert.rejects(inspectRun(f.dir,f.state.scope),/چند مانع/);
});

test('هر سه فرمان از پوشهٔ پیوندی نتیجهٔ واقعی و کد خروج می‌دهند',async t=>{
  const f=await fixture(t);
  await f.check();
  const alias=path.join(f.dir,'installed-scripts');
  await fs.symlink(fileURLToPath(new URL('.',import.meta.url)),alias,process.platform==='win32'?'junction':'dir');
  const cli=(name,args)=>spawnSync(process.execPath,[path.join(alias,name+'.mjs'),...args],{encoding:'utf8'});
  const result=cli('assess-run',['--dir',f.dir,'--scope-sha256',f.pin]);
  assert.equal(result.status,3,result.stderr);
  assert.equal(JSON.parse(result.stdout).outcome,'continue');
  for(const name of ['plan-batch','inventory']){
    const invalid=cli(name,['--invalid-input']);
    assert.equal(invalid.status,1);
    assert.ok(invalid.stderr.trim());
  }
});
