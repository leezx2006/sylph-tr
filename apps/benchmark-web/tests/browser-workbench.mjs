// Production UI checks. All API traffic is intercepted; public fixtures are not proof results.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import path from 'node:path';
const {chromium} = createRequire(import.meta.url)(process.env.SYLPH_PLAYWRIGHT_PATH);
const origin = process.env.SYLPH_UI_ORIGIN || 'http://127.0.0.1:3000';
const out = path.resolve(process.env.SYLPH_UI_EVIDENCE);
const fixture = JSON.parse(readFileSync(process.env.SYLPH_UI_FIXTURE, 'utf8')), parent = fixture.parent;
mkdirSync(out, {recursive: true});
const browser = await chromium.launch({executablePath: process.env.SYLPH_CHROME_PATH, headless: true});
const checks = [], errors = [], writes = [];
async function check(name, fn) {
  try {await fn(); checks.push({name, passed: true});}
  catch (error) {checks.push({name, passed: false, error: String(error)});}
}
try {
  const page = await browser.newPage({viewport: {width: 1440, height: 1000}});
  page.setDefaultTimeout(5000);
  page.on('pageerror', error => errors.push(String(error)));
  await page.route('**/*', route => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== origin) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    const reply = (body, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(body)});
    if (request.method() !== 'GET') {
      const body = request.postDataJSON(); writes.push({path: url.pathname, body});
      if (url.pathname.endsWith('/api/requirement-clarifications') && body.intent === 'patch_structured_review') return reply(fixture.failed);
      return reply({error: 'unexpected_ui_test_write'}, 403);
    }
    if (url.pathname.endsWith(`/api/requirement-clarifications/${parent.clarification_id}`)) return reply(parent);
    return reply({error: 'offline_ui_check', message: '界面核验 · 未连接模型和证明工具'}, 503);
  });
  await page.goto(origin);
  const nav = page.getByRole('navigation', {name: '协议工作流'});
  async function go(name) {
    if (!await nav.isVisible()) await page.locator('.workbench-mobile-menu').click();
    await nav.getByRole('button', {name: new RegExp(`^${name}`)}).click();
  }
  async function shot(name) {await page.evaluate(() => window.scrollTo(0, 0)); await page.screenshot({path: path.join(out, name)});}
  const source = page.getByLabel(/^自然语言需求/);
  await source.fill(parent.input.natural_language);
  await page.getByLabel('协议名称 / ID', {exact: true}).fill(parent.input.protocol_id);
  await page.evaluate(() => {
    const note = document.createElement('div'); note.textContent = '离线界面测试 · 公开样例 · 未调用模型或证明工具';
    note.style.cssText = 'position:fixed;bottom:8px;right:12px;padding:5px 9px;background:#eaf0f7;color:#53657c;border:1px solid #dce3ec;border-radius:4px;font-size:11px;z-index:100;pointer-events:none';
    document.body.append(note);
  });
  await check('input shows only source and extraction; settings and results are separate', async () => {
    assert.equal(await page.locator('#workbench-stage-title').innerText(), '协议输入');
    assert.equal(await page.locator('.studio-tabs').count(), 0);
    assert.equal(await page.getByRole('button', {name: '生成并验证', exact: true, includeHidden: true}).isVisible(), false);
    assert.equal(await page.getByText('原文对照', {exact: true}).count(), 0);
    await go('生成设置'); assert.equal(await source.isVisible(), false);
    assert.equal(await page.getByRole('button', {name: '生成并验证', exact: true}).isDisabled(), true);
    await go('运行与产物'); await page.getByText('等待本次运行', {exact: true}).waitFor();
    await go('结果与验收'); await page.getByText('尚无可审核的任务', {exact: true}).waitFor();
    await go('协议原文'); assert.equal(await source.inputValue(), parent.input.natural_language); assert.deepEqual(writes, []);
  });
  await shot('01-input-desktop.png');
  for (const width of [1440, 1280, 768, 390]) {
    await page.setViewportSize({width, height: 1000});
    await check(`input no horizontal overflow at ${width}px`, async () => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)));
    await shot(`input-${width}.png`);
  }
  await page.setViewportSize({width: 1440, height: 1000});
  await page.getByLabel('任务模式', {exact: true}).selectOption('synthesize_new');
  await page.locator('summary').filter({hasText: /^恢复已有需求审核记录$/}).click();
  await page.getByLabel('需求审核记录 ID').fill(parent.clarification_id);
  await page.getByRole('button', {name: '读取并核对原文', exact: true}).click();
  await page.waitForFunction(() => document.getElementById('workbench-stage-title')?.textContent === '审核概览');
  await check('loaded draft opens diagnostic overview without input and all editors', async () => {
    assert.equal(await source.isVisible(), false); assert.equal(await page.locator('.review-object:visible').count(), 0);
  });
  await go('消息交互与接收条件');
  await shot('review-initial-state.png');
  await page.getByLabel('审核对象', {exact: true}).selectOption('messages/ChallengeMessage');
  await check('one category and one object visible; context bound to that object', async () => {
    assert.equal(await page.locator('.review-object:visible').count(), 1);
    assert.equal(await page.locator('.review-category:visible').count(), 1);
    assert.match(await page.locator('.review-context').innerText(), /ChallengeMessage/);
    assert.equal(await page.locator('.review-section-index').count(), 0);
  });
  await shot('02-review-desktop.png');
  const field = page.getByLabel('messages/ChallengeMessage/fields', {exact: true});
  await field.fill('["workbench-unsaved-value"]');
  await check('category, object and stage changes preserve edits without confirmation', async () => {
    await page.getByLabel('审核对象', {exact: true}).selectOption('messages/AuthenticationMessage'); assert.equal(await field.isVisible(), false);
    await go('密码技术与绑定内容'); assert.equal(await page.locator('.review-object:visible').count(), 1);
    await go('保存与确认'); assert.equal(await page.getByRole('button', {name: '2. 确认并固定需求（不立即生成）', exact: true}).isDisabled(), true);
    await go('协议原文'); assert.equal(await source.inputValue(), parent.input.natural_language);
    await page.getByRole('button', {name: '运行历史', exact: true}).click();
    await page.getByRole('button', {name: '协议任务', exact: true}).click();
    await go('消息交互与接收条件'); await page.getByLabel('审核对象', {exact: true}).selectOption('messages/ChallengeMessage');
    assert.equal(await field.inputValue(), '["workbench-unsaved-value"]'); assert.deepEqual(writes, []);
  });
  await check('keyboard navigation moves focus into selected stage', async () => {
    await nav.getByRole('button', {name: /^功能与安全目标/}).focus(); await page.keyboard.press('Enter');
    assert.equal(await page.locator('#workbench-stage-title').innerText(), '功能与安全目标');
    await page.waitForFunction(() => document.activeElement.id === 'workbench-stage-title');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'workbench-stage-title');
  });
  await go('消息交互与接收条件');
  for (const width of [1280, 768, 390]) {
    await page.setViewportSize({width, height: 1000});
    await check(`review no horizontal overflow at ${width}px`, async () => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)));
    await shot(`review-${width}.png`);
  }
  await check('mobile menu switches stages then collapses', async () => {
    await go('保存与确认'); assert.equal(await nav.isVisible(), false);
    assert.equal(await page.locator('#workbench-stage-title').innerText(), '保存与确认');
  });
  await page.setViewportSize({width: 1440, height: 1000});
  await go('消息交互与接收条件');
  await field.locator('..').getByRole('button', {name: '应用此字段修改', exact: true}).click();
  await go('保存与确认');
  await page.getByLabel('本次修改的原文精确依据', {exact: true}).fill(parent.input.natural_language);
  await shot('03-save-confirm.png');
  await check('failed save preserves edits and quote on confirmation page', async () => {
    await page.getByRole('button', {name: '保存为新草案并重新检查', exact: true}).click();
    await page.getByText('本次保存失败的审计记录', {exact: true}).waitFor();
    assert.equal(await page.getByLabel('本次修改的原文精确依据', {exact: true}).inputValue(), parent.input.natural_language);
    assert.equal(await page.getByRole('button', {name: '2. 确认并固定需求（不立即生成）', exact: true}).isDisabled(), true);
    assert.equal(writes.length, 1); assert.equal(writes[0].body.intent, 'patch_structured_review');
  });
  await go('生成设置'); await shot('04-configuration.png');
  await check('no model or proof submissions and no uncaught errors', async () => {
    assert.ok(writes.every(request => request.body.intent === 'patch_structured_review')); assert.deepEqual(errors, []);
  });
} catch (error) {checks.push({name: 'browser scenario completed', passed: false, error: String(error)});}
finally {
  await browser.close();
  writeFileSync(path.join(out, 'checks.json'), JSON.stringify({scope: 'offline UI with public fixture', checks, errors, writes}, null, 2));
}
console.log(JSON.stringify(checks, null, 2));
if (checks.some(check => !check.passed)) process.exitCode = 1;
