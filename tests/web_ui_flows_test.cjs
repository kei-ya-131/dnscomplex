#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const ORIGIN = 'http://dnscomplex-review.invalid';
const PLAYWRIGHT_MODULE = process.env.DNSCOMPLEX_UI_PLAYWRIGHT_MODULE || 'playwright';
const OUTPUT_DIR = process.env.DNSCOMPLEX_UI_OUTPUT_DIR
  ? path.resolve(process.env.DNSCOMPLEX_UI_OUTPUT_DIR)
  : null;
const HEALTHY_SUMMARY = {
  sampled_at: 1796300000,
  cards: [
    {label: 'AI 出口', value: '正常', detail: 'fixture', state: 'ok'},
    {label: 'CN 出口', value: '異常', detail: 'fixture: probe failed', state: 'bad'},
    {label: 'Default', value: '正常', detail: 'fixture', state: 'ok'}
  ],
  warnings: [{title: 'CN 出口異常', detail: 'fixture: CN dataplane probe failed', next: 'fixture action'}],
  profiles: [
    {name: 'AI', state: 'ok', status: '正常', egress: 'IPsec', ip_policy: 'IPv4', dns_policy: 'fixture', detail: 'fixture AI ok'},
    {name: 'CN', state: 'bad', status: '異常', egress: 'IPsec', ip_policy: 'IPv4', dns_policy: 'fixture', detail: 'fixture CN failed'},
    {name: 'Default', state: 'ok', status: '正常', egress: 'direct', ip_policy: 'IPv4/IPv6', dns_policy: 'fixture', detail: 'fixture Default ok'}
  ],
  dns: {adguard: '正常', cache: 'SmartDNS', adguard_state: 'ok', cache_state: 'ok'}
};
const OPS_HEALTH = {
  status: 'degraded',
  sampled_at: 1796300000,
  checks: [
    {name: 'ai-ipsec-dataplane-probe', status: 'ok', detail: 'fixture AI ok'},
    {name: 'cn-ipsec-dataplane-probe', status: 'fail', detail: 'fixture CN probe failed', recommended_action: 'fixture CN remediation'},
    {name: 'default-ipv4-connectivity', status: 'ok', detail: 'fixture Default ok'}
  ]
};

function jsonResponse(data, status = 200) {
  return {status, contentType: 'application/json', body: JSON.stringify(data)};
}

function loadPlaywright() {
  try {
    return require(PLAYWRIGHT_MODULE);
  } catch (error) {
    throw new Error(
      `Cannot load Playwright module ${JSON.stringify(PLAYWRIGHT_MODULE)}. ` +
      'Set DNSCOMPLEX_UI_PLAYWRIGHT_MODULE to an installed Playwright module path.',
      {cause: error}
    );
  }
}

function runDryRun(tempRoot) {
  const env = {...process.env, DNSCOMPLEX_ROOT: tempRoot};
  const result = spawnSync('bash', [
    path.join(ROOT, 'install.sh'), '--dry-run', '--yes', '--config',
    path.join(ROOT, 'examples/routeros-policy.config.env')
  ], {cwd: ROOT, env, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024});
  if (result.error || result.status !== 0) {
    throw new Error(`install.sh dry-run failed (exit ${result.status}):\n${result.stderr || result.error}`);
  }
  return path.join(tempRoot, 'usr/local/lib/dnscomplex-web/app.py');
}

function extractRenderedHtml(appPath) {
  const python = String.raw`
import importlib.util, json, sys
path = sys.argv[1]
spec = importlib.util.spec_from_file_location("dnscomplex_ui_fixture_app", path)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
sys.stdout.write(app.HTML.replace("CONFIG_KEYS_PLACEHOLDER", json.dumps(app.CONFIG_KEYS)))
`;
  const result = spawnSync('python3', ['-c', python, appPath], {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024
  });
  if (result.error || result.status !== 0 || !result.stdout) {
    throw new Error(`Unable to extract rendered app HTML:\n${result.stderr || result.error || 'empty HTML output'}`);
  }
  return result.stdout;
}

async function prepareOutputDir() {
  if (!OUTPUT_DIR) return;
  await fs.mkdir(OUTPUT_DIR, {recursive: true});
  const entries = await fs.readdir(OUTPUT_DIR);
  if (entries.length) {
    throw new Error(`DNSCOMPLEX_UI_OUTPUT_DIR must be empty: ${OUTPUT_DIR}`);
  }
}

async function main() {
  await prepareOutputDir();
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'dnscomplex-web-ui-flows-'));
  let browser;
  const results = [];
  const requests = [];
  let scenario = 'normal';
  let finishHeldAction = null;
  const {chromium} = loadPlaywright();

  try {
    const appPath = runDryRun(path.join(tempRoot, 'root'));
    const selector = await fs.readFile(path.join(tempRoot, 'root/opt/dnscomplex-purevpn-selector/purevpn_selector.html'), 'utf8');
    const login = '<details id="purevpnLogin"><summary>PureVPN</summary>' +
      '<iframe id="purevpnLoginFrame" data-src="/purevpn/"></iframe></details>';
    const html = extractRenderedHtml(appPath).replace('<!-- PUREVPN_SELECTOR -->',
      selector.replace('<!-- PUREVPN_LOGIN -->', login));
    const launchOptions = {headless: true};
    if (process.env.DNSCOMPLEX_UI_CHROMIUM) {
      launchOptions.executablePath = path.resolve(process.env.DNSCOMPLEX_UI_CHROMIUM);
    }
    browser = await chromium.launch(launchOptions);
    const context = await browser.newContext({viewport: {width: 1440, height: 900}, serviceWorkers: 'block'});
    const page = await context.newPage();
    const consoleErrors = [];
    const pageErrors = [];
    page.on('console', message => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });
    page.on('pageerror', error => pageErrors.push(error.message));

    let addresses = '';
    await page.route('**/*', async route => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== ORIGIN) return route.abort();
      if (request.isNavigationRequest()) {
        return route.fulfill({status: 200, contentType: 'text/html; charset=utf-8', body: html});
      }
      if (!url.pathname.startsWith('/api/')) return route.fulfill({status: 404, body: 'fixture not found'});
      const payload = request.postDataJSON?.();
      requests.push({scenario, path: url.pathname, method: request.method(), payload});

      if (scenario === 'action-hold' && url.pathname === '/api/action' && payload?.action === 'doctor') {
        return new Promise(resolve => {
          finishHeldAction = () => resolve(route.fulfill(jsonResponse({ok: true, output: 'fixture doctor completed'})));
        });
      }
      if (scenario === 'all-503') return route.fulfill(jsonResponse({message: 'fixture service unavailable'}, 503));
      if (url.pathname === '/api/ops/health' && scenario === 'health-503') {
        return route.fulfill(jsonResponse({message: 'fixture health unavailable'}, 503));
      }
      if (url.pathname === '/api/me') return route.fulfill(jsonResponse({username: 'fixture operator', role: 'admin'}));
      if (url.pathname === '/api/ui/summary') return route.fulfill(jsonResponse(HEALTHY_SUMMARY));
      if (url.pathname === '/api/ops/health') return route.fulfill(jsonResponse(OPS_HEALTH));
      if (url.pathname === '/api/ops/soak/status') return route.fulfill(jsonResponse({ok: true, output: 'fixture no soak'}));
      if (url.pathname === '/api/status') return route.fulfill(jsonResponse({services: [], summary: 'fixture'}));
      if (url.pathname === '/api/traffic') return route.fulfill(jsonResponse({text: 'fixture counters'}));
      if (url.pathname === '/api/connections') {
        return route.fulfill(jsonResponse({connections: [], sampled_at: 1796300000, source: 'fixture', truncated: false}));
      }
      if (url.pathname === '/api/config') {
        if (request.method() === 'POST') {
          if (request.headers()['if-match'] !== '"rev"') return route.fulfill(jsonResponse({}, 412));
          addresses = payload.SMARTDNS_ADDRESSES;
          return route.fulfill(jsonResponse({operation_id:'a'.repeat(32)}, 202));
        }
        return route.fulfill({...jsonResponse({AI_EGRESS_MODE:'ipsec', CN_EGRESS_MODE:'ipsec',
          SMARTDNS_ADDRESSES:addresses, CN_STATIC_A_OVERRIDES:'youku.com=192.0.2.2'}), headers:{ETag:'"rev"'}});
      }
      if (url.pathname === '/api/purevpn/catalog') return route.fulfill(jsonResponse({
        services: [{id:'openai', label:'OpenAI'}, {id:'claude', label:'Claude'}],
        candidates: [{profile:'ai', region:'US', hostname:'ai.example'},
          {profile:'cn', region:'CN', hostname:'cn.example'}]
      }));
      if (url.pathname === '/api/purevpn/test') return route.fulfill(jsonResponse({
        job_id:'f'.repeat(32), total:2, estimate_seconds:170
      }, 202));
      if (url.pathname === '/api/purevpn/status') return route.fulfill(jsonResponse(url.searchParams.has('job_id')
        ? {state:'testing', completed:1, total:2, estimate_seconds:85, message:'fixture running'}
        : {state:'idle'}));
      if (url.pathname === '/api/domains') return route.fulfill(jsonResponse({sections: [], text: ''}));
      if (url.pathname === '/api/metrics/history') {
        return route.fulfill(jsonResponse({samples: [
          {ts: 1796299940, conntrack_usage_ratio: .12, dns_latency_p95_ms: 20, profile_connections_ai: 1, profile_connections_cn: 2, profile_connections_default: 3},
          {ts: 1796300000, conntrack_usage_ratio: .15, dns_latency_p95_ms: 25, profile_connections_ai: 2, profile_connections_cn: 3, profile_connections_default: 5}
        ]}));
      }
      if (url.pathname.startsWith('/api/operations/')) {
        return route.fulfill(jsonResponse({operation_id: 'a'.repeat(32), action: 'rules-domain', ok: true, phase: 'committed', message: 'fixture rule list applied'}));
      }
      if (url.pathname === '/api/wizard/schema') {
        return route.fulfill(jsonResponse({template: 'AI_EGRESS_MODE=ipsec\nCN_EGRESS_MODE=ipsec\n'}));
      }
      if (url.pathname === '/api/wizard/validate') {
        return route.fulfill(jsonResponse({ok: true, code: 0, output: 'fixture validation passed'}));
      }
      if (url.pathname === '/api/wizard/apply') return route.fulfill(jsonResponse({ok: true, output: 'fixture wizard applied'}));
      if (url.pathname === '/api/rules/preview') {
        return route.fulfill(jsonResponse({ok: true, action: payload.action, values: ['one.example', 'two.example'], revision: 'fixture-rev'}));
      }
      if (url.pathname === '/api/rules/domain') {
        return route.fulfill(jsonResponse({operation_id: 'a'.repeat(32), action: 'rules-domain'}, 202));
      }
      if (url.pathname === '/api/action') {
        return route.fulfill(jsonResponse({ok: true, output: `fixture ${payload?.action} completed`}));
      }
      return route.fulfill(jsonResponse({}));
    });

    async function captureScreenshot(name) {
      if (!OUTPUT_DIR) return;
      await page.screenshot({path: path.join(OUTPUT_DIR, name), fullPage: true});
    }
    async function check(name, run) {
      try {
        await run();
        results.push({name, ok: true});
        console.log(`PASS ${name}`);
      } catch (error) {
        results.push({name, ok: false, error: error.message});
        console.error(`FAIL ${name}: ${error.message}`);
      }
    }

    await page.goto(`${ORIGIN}/`);
    await page.locator('#profileCards .profile-card').nth(2).waitFor();
    await page.locator('#signedInAs').getByText('fixture operator').waitFor();
    await captureScreenshot('desktop-overview-1440.png');

    await check('1440px overview shows CN fail and AI/Default normal', async () => {
      assert.equal(await page.locator('#profileCards .profile-card').count(), 3);
      const cards = page.locator('#profileCards .profile-card');
      assert.match(await cards.nth(0).innerText(), /AI[\s\S]*正常/);
      assert.match(await cards.nth(1).innerText(), /CN[\s\S]*異常/);
      assert.match(await cards.nth(2).innerText(), /Default[\s\S]*正常/);
      assert.match(await page.locator('#warningList').innerText(), /CN 出口異常/);
      assert.match(await page.locator('#opsHealth').innerText(), /cn-ipsec-dataplane-probe[\s\S]*fixture CN probe failed/);
      const size = await page.evaluate(() => ({width: document.documentElement.scrollWidth}));
      assert.ok(size.width <= 1440, `desktop horizontal overflow ${size.width}`);
    });

    await check('Active tab loads only its relevant data', async () => {
      const initial = new Set(requests.filter(request => request.scenario === 'normal').map(request => request.path));
      assert.ok(initial.has('/api/ui/summary'));
      assert.ok(initial.has('/api/ops/health'));
      for (const endpoint of ['/api/connections', '/api/config', '/api/domains', '/api/metrics/history']) {
        assert.equal(initial.has(endpoint), false, `overview should not load ${endpoint}`);
      }
      const before = requests.length;
      await page.locator('nav').getByRole('button', {name: '流量趨勢'}).click();
      await page.waitForFunction(() => document.querySelector('#metricsMeta').textContent.includes('metrics.sqlite3'));
      const traffic = new Set(requests.slice(before).map(request => request.path));
      assert.ok(traffic.has('/api/metrics/history'));
      assert.ok(traffic.has('/api/traffic'));
      assert.equal(traffic.has('/api/connections'), false);
      await page.locator('nav').getByRole('button', {name: '總覽'}).click();
    });

    await check('Doctor result stays in Overview', async () => {
      await page.locator('#overview').getByRole('button', {name: '執行 Doctor'}).click();
      await page.waitForFunction(() => document.querySelector('#doctorOutput').textContent.includes('fixture doctor completed'));
      assert.equal(await page.locator('#overview').isVisible(), true);
      assert.equal(await page.locator('#doctorOutput').isVisible(), true);
    });

    await check('Navigation stays enabled during operation', async () => {
      scenario = 'action-hold';
      await page.locator('nav').getByRole('button', {name: '總覽'}).click();
      await page.locator('#overview').getByRole('button', {name: '執行 Doctor'}).click();
      await page.waitForFunction(() => document.querySelector('#doctorOutput').textContent.includes('處理中'));
      const dnsNavigation = page.locator('nav').getByRole('button', {name: 'DNS 去廣告'});
      assert.equal(await dnsNavigation.isEnabled(), true);
      await dnsNavigation.click();
      assert.equal(await page.locator('#dns').isVisible(), true);
      assert.ok(finishHeldAction, 'Doctor fixture request was not held');
      finishHeldAction();
      finishHeldAction = null;
      scenario = 'normal';
      await page.waitForFunction(() => document.querySelector('#doctorOutput').textContent.includes('fixture doctor completed'));
    });

    await check('DNS result stays in DNS page', async () => {
      await page.locator('nav').getByRole('button', {name: 'DNS 去廣告'}).click();
      const actionRequest = page.waitForRequest(request => request.url().endsWith('/api/action') && request.method() === 'POST');
      await page.locator('#dns').getByRole('button', {name: '測試 DNS'}).click();
      await actionRequest;
      await page.waitForFunction(() => document.querySelector('#dnsOutput').textContent.includes('fixture test-dns completed'));
      assert.equal(await page.locator('#dns').isVisible(), true);
      assert.equal(await page.locator('#dnsOutput').isVisible(), true);
    });

    await check('Hash reload, Back, empty hash and direct link work', async () => {
      await page.locator('nav').getByRole('button', {name: 'AI/CN 分流'}).click();
      assert.equal(new URL(page.url()).hash, '#split');
      await page.reload();
      assert.equal(await page.locator('#split').isVisible(), true);
      await page.locator('nav').getByRole('button', {name: '精靈'}).click();
      assert.equal(new URL(page.url()).hash, '#wizard');
      await page.goBack();
      assert.equal(await page.locator('#split').isVisible(), true);
      assert.equal(new URL(page.url()).hash, '#split');

      await page.goto(`${ORIGIN}/`);
      await page.waitForFunction(() => document.querySelector('#overview')?.classList.contains('active'));
      const overviewTab = page.locator('nav button[data-tab="overview"]');
      await overviewTab.focus();
      await page.keyboard.press('ArrowRight');
      assert.equal(await page.evaluate(() => document.activeElement?.dataset.tab), 'daily-test');
      assert.equal(await page.locator('#daily-test').isVisible(), true);
      await page.keyboard.press('Home');
      assert.equal(await page.evaluate(() => document.activeElement?.dataset.tab), 'overview');
      assert.equal(await page.locator('#overview').isVisible(), true);

      await page.goto(`${ORIGIN}/`);
      assert.equal(await page.locator('#overview').isVisible(), true);
      await page.goto(`${ORIGIN}/#connections`);
      assert.equal(await page.locator('#connections').isVisible(), true);
    });

    await check('SmartDNS validates, saves only addresses and confirms removal', async () => {
      await page.locator('nav button[data-tab="config"]').click();
      const field = page.locator('#addressRules');
      const button = page.getByRole('button', {name:'套用自訂解析'});
      const posts = () => requests.filter(r => r.method === 'POST' && r.path === '/api/config');
      for (const bad of ['a.example=127.0.0.999', 'x.example=::1\nX.example=::2', 'youku.com=::1']) {
        await field.fill(bad);
        await button.click();
        assert.match(await page.locator('#addressOutput').innerText(), /無效|重複|衝突/);
        assert.equal(posts().length, 0);
      }
      await field.fill('Nas.example = 192.0.2.9\nv6.example=2001:db8::1');
      await button.click();
      await page.getByText('已套用 2 條自訂解析。').waitFor({timeout:5000});
      assert.deepEqual(posts().at(-1).payload, {SMARTDNS_ADDRESSES:'nas.example=192.0.2.9 v6.example=2001:db8::1'});
      await page.waitForFunction(() => document.querySelector('#addressRules').value.startsWith('nas.example='));
      await field.fill('');
      page.once('dialog', dialog => dialog.accept());
      await button.click();
      await page.getByText('已套用 0 條自訂解析。').waitFor({timeout:5000});
      assert.equal(addresses, '');
    });

    await check('Multi-line rules preview retains both inputs then applies preview values', async () => {
      await page.locator('nav').getByRole('button', {name: 'AI/CN 分流'}).click();
      await page.locator('#domainValue').fill('one.example\ntwo.example');
      const previewRequestPromise = page.waitForRequest(request => request.url().endsWith('/api/rules/preview'));
      await page.locator('#split').getByRole('button', {name: '新增', exact: true}).click();
      const previewRequest = await previewRequestPromise;
      await page.waitForFunction(() => document.querySelector('#applyRulePreviewButton')?.disabled === false);
      assert.deepEqual(previewRequest.postDataJSON(), {
        action: 'add', profile: 'ai', kind: 'mixed', value: 'one.example\ntwo.example'
      });
      const applyRequestPromise = page.waitForRequest(request => request.url().endsWith('/api/rules/domain'));
      await page.locator('#applyRulePreviewButton').click();
      const applyRequest = await applyRequestPromise;
      assert.equal(applyRequest.postDataJSON().value, 'one.example\ntwo.example');
    });

    await check('Wizard Apply follows validation state and disables after candidate edit', async () => {
      await page.locator('nav').getByRole('button', {name: '精靈'}).click();
      const applyButton = page.locator('#applyWizardButton');
      assert.equal(await applyButton.isDisabled(), true, 'Apply starts disabled');
      await page.locator('#wizard').getByRole('button', {name: '載入 schema'}).click();
      await page.waitForFunction(() => document.querySelector('#wizardConfig').value.length > 0, null, {timeout: 7000});
      assert.equal(await page.locator('#wizardConfig').inputValue(), 'AI_EGRESS_MODE=ipsec\nCN_EGRESS_MODE=ipsec\n');
      assert.equal(await applyButton.isDisabled(), true, 'loading a candidate does not bypass validation');
      await page.locator('#wizard').getByRole('button', {name: '驗證'}).click();
      await page.waitForFunction(() => document.querySelector('#wizardOutput').textContent.includes('fixture validation passed'), null, {timeout: 7000});
      assert.equal(await applyButton.isDisabled(), false, 'validated current value enables Apply');
      await page.locator('#wizardConfig').fill('AI_EGRESS_MODE=xray\nCN_EGRESS_MODE=ipsec\n');
      await page.waitForFunction(() => document.querySelector('#applyWizardButton').disabled === true);
      assert.equal(await applyButton.isDisabled(), true, 'editing candidate disables Apply again');
      assert.match(await page.locator('#wizardOutput').innerText(), /設定已變更.*重新驗證/);
      assert.equal(requests.filter(request => request.path === '/api/wizard/apply').length, 0);
    });

    await check('390px and 320px mobile layouts have no horizontal overflow', async () => {
      await page.setViewportSize({width: 390, height: 844});
      await page.locator('nav').getByRole('button', {name: 'AI/CN 分流'}).click();
      await captureScreenshot('mobile-split-390.png');
      const size390 = await page.evaluate(() => ({width: document.documentElement.scrollWidth}));
      assert.ok(size390.width <= 390, `390px horizontal overflow ${size390.width}`);
      await page.setViewportSize({width: 320, height: 740});
      const size320 = await page.evaluate(() => ({width: document.documentElement.scrollWidth}));
      assert.ok(size320.width <= 320, `320px horizontal overflow ${size320.width}`);
      await captureScreenshot('mobile-split-320.png');
    });

    await check('PureVPN hash entry and CN all-node test show progress', async () => {
      await page.setViewportSize({width: 1440, height: 900});
      await page.goto(`${ORIGIN}/?purevpn-fixture#split`);
      await page.locator('#purevpnServices input[value="claude"]').check();
      assert.equal(await page.locator('#purevpnLoginFrame').getAttribute('src'), null);
      await page.locator('#purevpnTabCn').click();
      const refreshed = page.waitForResponse(response => response.url().endsWith('/api/purevpn/catalog'));
      await page.locator('#purevpnRefresh').click();
      await refreshed;
      const submitted = page.waitForRequest(request => request.url().endsWith('/api/purevpn/test'));
      await page.locator('#purevpnTestAll').click();
      const request = await submitted;
      assert.equal(await request.headerValue('content-type'), 'application/json');
      assert.equal(await request.headerValue('x-dnscomplex-purevpn'), '1');
      assert.deepEqual(request.postDataJSON(), {profile:'cn', services:['openai','claude'], scope:'all'});
      await page.waitForFunction(() => document.querySelector('#purevpnProgress').textContent.includes('1／2'));
    });

    await check('503 health/API errors remain visible without false healthy state', async () => {
      scenario = 'health-503';
      await page.goto(`${ORIGIN}/health-503`);
      await page.waitForFunction(() => document.querySelector('#opsHealth').textContent.includes('無法讀取健康檢查'));
      assert.doesNotMatch(await page.locator('#opsHealth').innerText(), /所有核心檢查暫時正常/);
      scenario = 'all-503';
      await page.goto(`${ORIGIN}/all-503`);
      await page.waitForFunction(() => document.querySelector('#summaryState').textContent.includes('無法讀取健康資料'));
      assert.doesNotMatch(await page.locator('#summaryState').innerText(), /正常/);
    });

    const unexpectedConsoleErrors = consoleErrors.filter(message => !message.includes('503 (Service Unavailable)'));
    results.push({
      name: 'No browser JavaScript errors; 503 network console notices are expected',
      ok: unexpectedConsoleErrors.length === 0 && pageErrors.length === 0,
      consoleErrors,
      pageErrors
    });
    if (unexpectedConsoleErrors.length || pageErrors.length) {
      console.error('Unexpected browser errors', unexpectedConsoleErrors, pageErrors);
    } else {
      console.log('PASS no browser JavaScript errors (expected 503 network notices captured)');
    }

    if (OUTPUT_DIR) {
      await fs.writeFile(path.join(OUTPUT_DIR, 'result.json'), JSON.stringify({results, requests: requests.length}, null, 2));
    }
    const failures = results.filter(result => !result.ok);
    console.log(`Web UI fixture: ${results.length - failures.length}/${results.length} checks passed; ${requests.length} mocked API requests.`);
    if (failures.length) process.exitCode = 1;
  } finally {
    if (browser) await browser.close();
    await fs.rm(tempRoot, {recursive: true, force: true});
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
