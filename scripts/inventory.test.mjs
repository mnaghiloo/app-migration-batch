import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from './inventory.mjs';
import { planBatch } from './plan-batch.mjs';

test('فهرست مستقل دو میزبان، اختلاف و عضو خارج از دامنه', async () => {
  const parent = await fs.realpath(os.tmpdir());
  const tmp = await fs.mkdtemp(path.join(parent,'batch-inventory-'));
  const scope = Buffer.from(JSON.stringify({app:'demo',entries:[{path:'maps/نقشه',kind:'file'},{path:'maps/empty',kind:'dir'}]}));
  const src = path.join(tmp,'a'), dst = path.join(tmp,'b');
  const locations = (root,name) => ({roots:{maps:root},relative:{'maps/نقشه':name}});
  try {
    for(const root of [src,dst]) await fs.mkdir(path.join(root,'empty'),{recursive:true});
    await fs.writeFile(path.join(src,'original'),'sample');
    const a = await inventory(scope,locations(src,'original'),{exact:true});
    assert.equal(a.entries[0].sha256,createHash('sha256').update('sample').digest('hex'));
    const spec = JSON.parse(scope);
    await assert.rejects(inventory(scope,locations(src,'original'),{checkPins:true}));
    spec.entries[0].expectedSha256 = createHash('sha256').update('other!').digest('hex');
    await assert.rejects(inventory(Buffer.from(JSON.stringify(spec)),locations(src,'original'),{checkPins:true}));
    spec.entries[0].expectedSha256 = a.entries[0].sha256;
    await inventory(Buffer.from(JSON.stringify(spec)),locations(src,'original'),{checkPins:true,exact:true});
    assert.equal((await inventory(scope,locations(dst,'copy'))).entries.length,1);
    await assert.rejects(inventory(scope,locations(dst,'copy'),{requireAll:true}));
    await fs.copyFile(path.join(src,'original'),path.join(dst,'copy'));
    const b = await inventory(scope,locations(dst,'copy'),{exact:true});
    assert.equal(planBatch(a,b,undefined,'verify').reuse.length,2);
    await fs.writeFile(path.join(dst,'extra'),'');
    await assert.rejects(inventory(scope,locations(dst,'copy'),{exact:true}));
    await assert.rejects(inventory(scope,locations(src,'../original')));
    await assert.rejects(inventory(scope,locations(src,'.env')));
    await assert.rejects(inventory(scope,{roots:{maps:src,extra:dst}}));
    await assert.rejects(inventory(scope,locations(path.join(tmp,'absent'),'file')));
  } finally {
    const actual = await fs.realpath(tmp);
    assert.equal(path.dirname(actual),parent);
    assert.ok(path.basename(actual).startsWith('batch-inventory-'));
    await fs.rm(actual,{recursive:true,force:true});
  }
});
