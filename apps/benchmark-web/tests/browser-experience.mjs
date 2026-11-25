// Explicit offline browser check. Uses preinstalled Playwright/Chrome only.
import assert from 'node:assert/strict';
import path from 'node:path';
import {createRequire} from 'node:module';
import {readFileSync,mkdirSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {createServer} from 'vite';
import react from '@vitejs/plugin-react';

const app=path.resolve(import.meta.dirname,'..');
const out=path.resolve(process.env.SYLPH_UI_EVIDENCE);
const fixture=readFileSync(process.env.SYLPH_UI_FIXTURE,'utf8');
const {chromium}=createRequire(import.meta.url)(process.env.SYLPH_PLAYWRIGHT_PATH);
const fixturePlugin={name:'offline-fixture',configureServer(s){s.middlewares.use('/fixture',(_req,res)=>{res.setHeader('Content-Type','application/json');res.end(fixture);});}};
const sourceRoot=path.resolve(process.env.SYLPH_UI_SOURCE_ROOT || app);
const server=await createServer({configFile:false,root:path.join(app,'tests/fixtures/experience'),plugins:[react(),fixturePlugin],
  define:{'process.env.NEXT_PUBLIC_BENCHMARK_API_URL':JSON.stringify('/api/sylph')},
  resolve:{alias:{'@':sourceRoot,react:path.join(app,'node_modules/react'),'react-dom':path.join(app,'node_modules/react-dom')}},
  server:{host:'127.0.0.1',port:0,fs:{allow:[app,sourceRoot]}},
});
await server.listen();
const browser=await chromium.launch({executablePath:process.env.SYLPH_CHROME_PATH,headless:true});
const context=await browser.newContext({viewport:{width:1280,height:960},acceptDownloads:true});
const page=await context.newPage();
page.setDefaultTimeout(4000);
const url=`http://127.0.0.1:${server.httpServer.address().port}`;
console.log(JSON.stringify({sourceRoot,fixture:process.env.SYLPH_UI_FIXTURE,fixture_sha256:createHash('sha256').update(fixture).digest('hex'),evidence:out,browser:browser.version(),url}));
const checks=[];
const check=async(name,fn)=>{try {await fn();checks.push({name,passed:true});}catch(e){checks.push({name,passed:false,error:String(e)});}};
page.on('pageerror',error=>checks.push({name:'uncaught browser error',passed:false,error:String(error)}));
await page.route('**/*',route=>{
  const requestUrl=route.request().url();
  if(requestUrl.startsWith(url+'/api/'))return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'offline_ui_fixture',message:'离线界面核验：未连接真实后端'})});
  return requestUrl.startsWith(url) || requestUrl.startsWith('data:') ? route.continue() : route.abort();
});
mkdirSync(out,{recursive:true});
const parent=JSON.parse(fixture).parent;
async function restore(query='') {
  await page.goto(url+query);
  await page.getByLabel('任务模式',{exact:true}).selectOption('synthesize_new');
  await page.locator('details').filter({has:page.locator('summary',{hasText:'恢复已有需求审核记录'})}).locator('summary').first().click();
  await page.getByLabel('需求审核记录 ID').fill(parent.clarification_id);
  await page.getByRole('button',{name:'读取并核对原文',exact:true}).click();
  await page.getByText('按类别核对与修改',{exact:true}).waitFor();
}
async function edit() {
  const field=page.getByLabel('messages/ChallengeMessage/fields',{exact:true});
  const category=page.locator('details.review-category').filter({has:field});
  if (!await category.getAttribute('open').then(x=>x!==null)) await category.locator('summary').first().click();
  await field.fill('"wrong field type"');
  await field.locator('..').getByRole('button',{name:'应用此字段修改',exact:true}).click();
  await page.getByLabel('本次修改的原文精确依据',{exact:true}).fill(parent.input.natural_language);
}
try {
  await restore();
  await check('category index opens and focuses every review section without losing buffered edits', async()=>{
    const field=page.getByLabel('messages/ChallengeMessage/fields',{exact:true});
    const category=page.locator('details.review-category').filter({has:field});
    const categoryId=await category.getAttribute('id');
    await page.locator('.review-section-index').locator(`button[aria-controls="${categoryId}"]`).click();
    await field.fill('["unsaved-workbench-value"]');
    const links=page.locator('.review-section-index button');
    assert.equal(await links.count(),6);
    for(let i=0;i<await links.count();i++) {
      const link=links.nth(i),id=await link.getAttribute('aria-controls');
      await link.click();
      assert.ok(await page.locator(`[id="${id}"]`).evaluate(e=>e.open && e.querySelector('summary')===document.activeElement));
    }
    assert.equal(await field.inputValue(),'["unsaved-workbench-value"]');
    await page.locator('.review-section-index').locator(`button[aria-controls="${categoryId}"]`).click();
    await category.screenshot({path:path.join(out,'category-review.png')});
  });
  await edit();
  await page.getByRole('button',{name:'保存为新草案并重新检查',exact:true}).scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'editing.png')});
  await page.getByRole('button',{name:'保存为新草案并重新检查',exact:true}).click();
  await page.waitForFunction(()=>window.fixtureCalls.includes('save'));
  await page.waitForTimeout(100);
  await check('validation rejection preserves editable input and source quote',async()=>{
    assert.equal(await page.getByLabel('messages/ChallengeMessage/fields',{exact:true}).inputValue(),'"wrong field type"');
    assert.equal(await page.getByLabel('本次修改的原文精确依据',{exact:true}).inputValue(),parent.input.natural_language);
    assert.equal(await page.getByRole('button',{name:'2. 确认并固定需求（不立即生成）',exact:true}).isDisabled(),true);
  });
  await page.screenshot({path:path.join(out,'save-rejected.png')});
  await check('save errors receive focus and keep the independent diagnostic record',async()=>{
    assert.equal(await page.locator('[role="alert"]').filter({hasText:'保存未通过校验'}).evaluate(e=>e===document.activeElement),true);
    assert.equal(await page.getByText('本次保存失败的审计记录',{exact:true}).count(),1);
  });
  await check('copy rejection is announced and download keeps exact JSON',async()=>{
    await page.getByText('复制下载核验',{exact:true}).click();
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:()=>Promise.reject(new Error('permission denied'))}}));
    await page.getByRole('button',{name:'复制 JSON',exact:true}).click();
    await page.getByText(/复制失败/).waitFor({timeout:1500});
    const pending=page.waitForEvent('download');
    await page.locator('.json-viewer').getByRole('button',{name:'下载',exact:true}).click();
    const download=await pending;
    await download.saveAs(path.join(out,'downloaded-fixture.json'));
    const downloaded=JSON.parse(readFileSync(await download.path(),'utf8'));
    assert.equal(downloaded.text,'长内容'.repeat(500));
  });
  await check('no automatic model calls',async()=>assert.ok(!(await page.evaluate(()=>window.fixtureCalls)).includes('model')));
  await check('refresh restores only explicit same-version input and never confirmation or model authorization',async()=>{
    page.once('dialog',dialog=>dialog.accept());
    await page.reload();
    await page.getByLabel('任务模式',{exact:true}).selectOption('synthesize_new');
    await page.getByRole('button',{name:'恢复本页未保存输入（需重新检查）',exact:true}).click();
    assert.equal(await page.getByLabel('messages/ChallengeMessage/fields',{exact:true}).inputValue(),'"wrong field type"');
    assert.equal(await page.getByLabel('本次修改的原文精确依据',{exact:true}).inputValue(),parent.input.natural_language);
    assert.equal(await page.getByRole('button',{name:'2. 确认并固定需求（不立即生成）',exact:true}).isDisabled(),true);
    assert.equal(await page.getByRole('checkbox').first().isChecked(),false);
    assert.ok(!(await page.evaluate(()=>window.fixtureCalls)).includes('model'));
  });
  await page.getByRole('button',{name:'撤销全部未保存修改',exact:true}).click();
  await check('undo clears the local input copy',async()=>assert.equal(await page.evaluate(()=>Object.keys(sessionStorage).filter(k=>k.startsWith('sylphtr.review-input.v1.')).length),0));
  await restore('?save=network');await edit();
  await page.getByRole('button',{name:'保存为新草案并重新检查',exact:true}).click();
  await page.getByRole('alert').filter({hasText:'测试连接中断'}).waitFor();
  await check('network save failure preserves input',async()=>{
    assert.equal(await page.getByLabel('messages/ChallengeMessage/fields',{exact:true}).inputValue(),'"wrong field type"');
    assert.equal(await page.getByLabel('本次修改的原文精确依据',{exact:true}).inputValue(),parent.input.natural_language);
  });
  await page.getByRole('button',{name:'撤销全部未保存修改',exact:true}).click();
  await restore('?save=slow');await edit();
  await page.getByRole('button',{name:'保存为新草案并重新检查',exact:true}).evaluate(e=>{e.click();e.click();});
  await page.getByLabel('当前原文',{exact:true}).fill('Changed source must not receive the old response.');
  await page.waitForTimeout(450);
  await check('duplicate saves issue one request and late replies cannot replace changed source input',async()=>{
    assert.equal((await page.evaluate(()=>window.fixtureCalls)).filter(x=>x==='save').length,1);
    assert.equal(await page.getByLabel('当前原文',{exact:true}).inputValue(),'Changed source must not receive the old response.');
    assert.equal(await page.getByLabel('messages/ChallengeMessage/fields',{exact:true}).inputValue(),'"wrong field type"');
    assert.equal(await page.getByText('本次保存失败的审计记录',{exact:true}).count(),0);
  });
  await page.getByRole('button',{name:'撤销全部未保存修改',exact:true}).click();
  await page.getByLabel('当前原文',{exact:true}).fill(parent.input.natural_language);
  await page.getByText('按类别核对与修改',{exact:true}).waitFor();
  const jsonField=page.getByLabel('messages/ChallengeMessage/fields',{exact:true});
  const category=page.locator('details.review-category').filter({has:jsonField});
  if(await category.getAttribute('open')===null)await category.locator('summary').first().click();
  await jsonField.fill('[');
  await check('invalid JSON has associated feedback, blocks apply and survives collapsing a category',async()=>{
    assert.equal(await jsonField.getAttribute('aria-invalid'),'true');
    const id=await jsonField.getAttribute('aria-describedby');assert.ok(id);const feedback=page.locator(`[id="${id}"]`);
    assert.match(await feedback.innerText(),/格式不完整/);assert.equal(await feedback.isVisible(),true);
    assert.equal(await jsonField.locator('..').getByRole('button',{name:'应用此字段修改',exact:true}).isDisabled(),true);
    await category.locator('summary').first().click();await category.locator('summary').first().click();assert.equal(await jsonField.inputValue(),'[');
    assert.match(await page.getByLabel('修改后需要重核的依赖').innerText(),/尚未完成依赖检查/);
  });
  await page.setViewportSize({width:360,height:800});
  await jsonField.scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'narrow-editor.png')});
  await check('narrow editor has no document overflow',async()=>assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)));
  await check('Tab skips the disabled apply action and reaches the field undo action',async()=>{
    await jsonField.focus();await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(()=>document.activeElement.textContent),'撤销此字段输入');
  });
  await page.getByRole('button',{name:'撤销全部未保存修改',exact:true}).click();
  for(const [view,title] of [['验证超时','验证超时，尚无完整结论'],['当前不支持','当前能力尚不支持，未完成验收'],['待独立审核','等待独立保真审核'],['历史证据失效','历史或失效证据，待重验']]) {
    await page.getByLabel('核验视图').selectOption(view);
    await page.getByRole('heading',{name:title,exact:true}).waitFor();
    await check(`${view}: explicit gaps, next action and no certified download`,async()=>{
      assert.equal(await page.getByRole('heading',{name:'已确认什么'}).count(),1);
      assert.equal(await page.getByRole('heading',{name:'还缺少什么'}).count(),1);
      assert.equal(await page.getByRole('button',{name:'下载已验收模型'}).count(),0);
    });
    await page.getByRole('heading',{name:title,exact:true}).scrollIntoViewIfNeeded();
    await page.screenshot({path:path.join(out,`result-${view}.png`)});
    await check(`${view}: narrow result has no document overflow`,async()=>assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)));
  }
  await page.setViewportSize({width:1280,height:960});
  await page.getByLabel('核验视图').selectOption('验证超时');
  await page.getByRole('button',{name:'查看验证记录',exact:true}).click();
  await check('result action focuses the requested evidence tab; arrow and Home/End navigation work',async()=>{
    await page.waitForFunction(()=>document.activeElement?.id==='workflow-tab-verification');
    await page.keyboard.press('Home');assert.equal(await page.evaluate(()=>document.activeElement.id),'workflow-tab-input');
    await page.keyboard.press('End');assert.equal(await page.evaluate(()=>document.activeElement.id),'workflow-tab-artifacts');
    await page.keyboard.press('ArrowUp');assert.equal(await page.evaluate(()=>document.activeElement.id),'workflow-tab-model_calls');
    await page.getByRole('tab',{name:/查看进度/}).focus();await page.keyboard.press('ArrowRight');
    assert.equal(await page.evaluate(()=>document.activeElement.id),'studio-tab-audit');
  });
  await page.getByRole('heading',{name:'验证超时，尚无完整结论',exact:true}).scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'result-desktop.png')});
  await page.goto(url+'?workspace=1');
  await page.getByRole('navigation',{name:'工作区导航'}).waitFor();
  await page.getByLabel('自然语言需求',{exact:false}).first().waitFor();
  await page.waitForTimeout(300);
  await page.screenshot({path:path.join(out,'real-workspace-offline.png')});
  await check('real console keeps editable input available with an offline API',async()=>{
    assert.equal(await page.getByRole('navigation',{name:'工作区导航'}).count(),1);
    assert.equal(await page.getByLabel('自然语言需求',{exact:false}).first().isEditable(),true);
    assert.equal(await page.getByRole('button',{name:'下载已验收模型'}).count(),0);
  });
} finally {
  writeFileSync(path.join(out,'browser-results.json'),JSON.stringify(checks,null,2));
  console.log(JSON.stringify(checks,null,2));
  await browser.close();await server.close();
}
if(checks.some(x=>!x.passed))process.exitCode=1;
