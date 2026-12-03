#!/usr/bin/env node
'use strict';

const { lstat, mkdir, mkdtemp, rename, rm, writeFile } = require('node:fs/promises');
const { dirname, join, resolve } = require('node:path');
const { parseArgs } = require('node:util');

const portal = 'https://my.purevpn.com';
const manualPath = '/v2/dashboard/manual-config';
const regions = [
  { profile: 'cn', region: 'CN', name: 'China', cities: ['Beijing', 'Shanghai'] },
  { profile: 'ai', region: 'US', name: 'United States' },
  { profile: 'ai', region: 'JP', name: 'Japan' },
  { profile: 'ai', region: 'TW', name: 'Taiwan' },
  { profile: 'ai', region: 'GB', name: 'United Kingdom' },
  { profile: 'ai', region: 'AU', name: 'Australia' },
];
const download = /^(?:下载|下載|Download)$/i;
const generate = /^(?:生成|產生|Generate)$/i;
const cancel = /^(?:Cancel|取消)$/i;
const denied = /City Not Allowed/i;
const loginNeededExit = 3;

async function listCities(page, name) {
  const country = page.getByRole('heading', { name, exact: true, level: 3 });
  const countText = await country.locator('..').innerText();
  const count = Number(countText.match(/(\d+)\s*(?:Locations?|位置|地点|地點)/i)?.[1]);
  if (!Number.isSafeInteger(count) || count < 1 || count > 100) {
    throw new Error(`${name}: the portal did not show a recognized city count`);
  }
  await country.locator('../..').getByRole('button').first().click();
  const names = await country.evaluate((heading, expectedCount) => {
    let container = heading.parentElement;
    for (let depth = 0; container && depth < 6; depth += 1) {
      const headings = [...container.querySelectorAll('h3')];
      if (headings.length === expectedCount + 1 && headings[0] === heading) {
        return headings.slice(1).map(city => city.textContent.trim());
      }
      if (headings.length > expectedCount + 1) break;
      container = container.parentElement;
    }
    return [];
  }, count);
  if (names.length !== count || names.includes('') || new Set(names).size !== count) {
    throw new Error(`${name}: the expanded city list did not match its displayed count`);
  }
  return names;
}

async function readCity(page, name, city) {
  const heading = page.getByRole('heading', { name: city, exact: true, level: 3 });
  const dialog = page.getByRole('dialog');
  await heading.locator('../../..').getByRole('button', { name: download }).click();
  await dialog.getByRole('combobox').selectOption({ label: 'IKEV' });
  await dialog.getByRole('button', { name: generate }).click();
  const title = dialog.getByText('IKEV Server Address', { exact: true });
  const refusal = dialog.getByText(denied);
  try {
    await title.or(refusal).first().waitFor({ state: 'visible', timeout: 15000 });
  } catch (error) {
    throw new Error(`${city}, ${name}: no IKEV result or explicit city rejection appeared`, { cause: error });
  }
  const text = await dialog.innerText();
  await dialog.getByRole('button', { name: cancel }).click();
  await dialog.waitFor({ state: 'hidden' });
  if (denied.test(text)) return null;

  const location = text.match(/^(?:位置|Location)\s*[:：]\s*(.+)$/im)?.[1]?.trim();
  const server = text.match(/^(?:服务器|伺服器|Server(?: Address)?)\s*[:：]\s*([^\s]+)/im)?.[1]?.toLowerCase();
  const pureVpnHost = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:ptoserver\.com|pointtoserver\.com|dnsdialer\.com)$/;
  if (location !== `${city}, ${name}` || !pureVpnHost.test(server ?? '')) {
    throw new Error(`${city}, ${name}: the result location or IKEV hostname did not match`);
  }
  return server;
}

async function collectToFile(page, outputPath) {
  await page.getByRole('heading', { name: /^(?:Manual Configuration|手动配置|手動設定)$/i, level: 2 }).waitFor();
  const candidates = [];
  const excluded = [];
  for (const { profile, region, name, cities } of regions) {
    const listed = await listCities(page, name);
    for (const city of cities ?? listed) {
      const entry = { profile, region, city };
      if (!listed.includes(city)) {
        excluded.push({ ...entry, reason: 'city-not-listed' });
        continue;
      }
      const hostname = await readCity(page, name, city);
      if (hostname) candidates.push({ ...entry, hostname });
      else excluded.push({ ...entry, reason: 'city-not-allowed' });
    }
  }
  if (!candidates.length) throw new Error('The portal returned no candidate endpoints');

  const report = {
    version: 1,
    source: `${portal}${manualPath}`,
    collected_at: new Date().toISOString(),
    candidates,
    excluded,
  };
  const directory = dirname(resolve(outputPath));
  await mkdir(directory, { recursive: true });
  const staging = await mkdtemp(join(directory, '.purevpn-'));
  try {
    const file = join(staging, 'candidates.json');
    await writeFile(file, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
    await rename(file, resolve(outputPath));
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
  return report;
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      help: { type: 'boolean' },
      profile: { type: 'string' },
      headless: { type: 'boolean' },
      background: { type: 'boolean' },
    },
  });
  const usage = 'Usage: node tools/purevpn_collect.cjs [--profile DIRECTORY] [--headless | --background] OUTPUT.json';
  if (values.help) {
    console.log(usage);
    return;
  }
  const unattended = values.headless || values.background;
  if (positionals.length !== 1 || (unattended && !values.profile) || (values.headless && values.background)) throw new Error(usage);
  const { chromium } = require('playwright');
  const launch = { headless: Boolean(values.headless) };
  if (process.env.PUREVPN_CHROMIUM_PATH) {
    launch.executablePath = process.env.PUREVPN_CHROMIUM_PATH;
    launch.chromiumSandbox = true;
  }
  let browser;
  let context;
  try {
    if (values.profile) {
      const directory = resolve(values.profile);
      await mkdir(directory, { recursive: true, mode: 0o700 });
      const profile = await lstat(directory);
      if (!profile.isDirectory() || profile.uid !== process.getuid() || (profile.mode & 0o077)) {
        throw new Error('Use a dedicated browser profile directory owned by this user with permissions 0700.');
      }
      context = await chromium.launchPersistentContext(directory, launch);
    } else {
      browser = await chromium.launch(launch);
      context = await browser.newContext();
    }
    const page = context.pages()[0] ?? await context.newPage();
    page.setDefaultTimeout(8000);
    await page.goto(`${portal}${manualPath}`, { waitUntil: 'domcontentloaded' });
    if (!unattended) console.error('If the official PureVPN page asks you to sign in or verify, complete it in the browser window.');
    try {
      await page.waitForFunction(({ origin, path }) => {
        if (location.origin !== origin || !location.pathname.startsWith('/v2/dashboard/')) return false;
        if (location.pathname !== path) return true;
        return [...document.querySelectorAll('h2')].some(heading =>
          /^(?:Manual Configuration|手动配置|手動設定)$/i.test(heading.textContent.trim()));
      }, { origin: portal, path: manualPath }, { timeout: unattended ? 12000 : 300000 });
      if (new URL(page.url()).pathname !== manualPath) {
        await page.goto(`${portal}${manualPath}`, { waitUntil: 'domcontentloaded' });
      }
      await page.getByRole('heading', { name: /^(?:Manual Configuration|手动配置|手動設定)$/i, level: 2 }).waitFor();
    } catch {
      if (new URL(page.url()).origin === 'https://auth.purevpn.com') {
        process.exitCode = loginNeededExit;
      }
      throw new Error('The PureVPN member page is unavailable or requires sign-in. Run the headed command to complete sign-in and verification.');
    }
    const report = await collectToFile(page, positionals[0]);
    console.log(`Collected ${report.candidates.length} candidates (${report.excluded.length} excluded) to ${positionals[0]}`);
  } finally {
    if (browser) await browser.close();
    else if (context) await context.close();
  }
}

if (require.main === module) {
  main().catch(error => {
    console.error(`PureVPN collection failed: ${error.message.split('\n')[0]}`);
    process.exitCode ||= 1;
  });
}

module.exports = { collectToFile };
