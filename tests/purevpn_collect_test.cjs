const assert = require('node:assert/strict');
const { mkdtemp, readFile, rm, writeFile } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const { chromium } = require('playwright');
const { collectToFile } = require('../tools/purevpn_collect.cjs');

const regions = {
  China: ['Beijing', 'Shanghai', 'Other'],
  'United States': ['Seattle', 'Las Vegas'],
  Japan: ['Tokyo'],
  Taiwan: ['Taipei'],
  'United Kingdom': ['London'],
  Australia: ['Sydney'],
};

function portalPage(wrongLocation) {
  return `<h2>Manual Configuration</h2><main></main><dialog></dialog><script>
    const regions = ${JSON.stringify(regions)};
    const dialog = document.querySelector('dialog');
    for (const [region, cities] of Object.entries(regions)) {
      const card = document.createElement('section');
      card.innerHTML = '<div><div><h3>'+region+'</h3><p>'+cities.length+' 位置</p></div><button></button></div><div></div>';
      card.querySelector('button').onclick = () => {
        document.querySelectorAll('section > div:nth-child(2)').forEach(el => el.replaceChildren());
        for (const city of cities) {
          const row = document.createElement('div');
          row.innerHTML = '<div><div><h3>'+city+'</h3></div></div><button>下载</button>';
          row.querySelector('button').onclick = () => {
            dialog.innerHTML = '<select><option>选择协议</option><option>IKEV</option></select><button>生成</button><button>Cancel</button>';
            dialog.lastElementChild.onclick = () => dialog.close();
            dialog.querySelector('button').onclick = () => {
              if (dialog.querySelector('select').value !== 'IKEV') return;
              if (city === 'Las Vegas') {
                dialog.insertAdjacentHTML('beforeend', '<p>City Not Allowed !</p>');
                return;
              }
              const location = ${JSON.stringify(wrongLocation)} && city === 'Seattle' ? 'Miami' : city;
              const host = city.toLowerCase()+'-ikev.ptoserver.com';
              dialog.innerHTML = '<h3>IKEV Server Address</h3><p>位置: '+location+', '+region+'</p><p>服务器:</p><p>'+host+'</p><button>Cancel</button>';
              dialog.lastElementChild.onclick = () => dialog.close();
            };
            dialog.showModal();
          };
          card.lastElementChild.append(row);
        }
      };
      document.querySelector('main').append(card);
    }
  </script>`;
}

test('collects each eligible city and preserves the prior export if the portal returns the wrong city', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'dnscomplex-purevpn-test-'));
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    const destination = join(folder, 'candidates.json');
    await page.setContent(portalPage(false));
    await collectToFile(page, destination);
    const snapshot = JSON.parse(await readFile(destination, 'utf8'));
    assert.deepEqual(snapshot.candidates, [
      { profile: 'cn', region: 'CN', city: 'Beijing', hostname: 'beijing-ikev.ptoserver.com' },
      { profile: 'cn', region: 'CN', city: 'Shanghai', hostname: 'shanghai-ikev.ptoserver.com' },
      { profile: 'ai', region: 'US', city: 'Seattle', hostname: 'seattle-ikev.ptoserver.com' },
      { profile: 'ai', region: 'JP', city: 'Tokyo', hostname: 'tokyo-ikev.ptoserver.com' },
      { profile: 'ai', region: 'TW', city: 'Taipei', hostname: 'taipei-ikev.ptoserver.com' },
      { profile: 'ai', region: 'GB', city: 'London', hostname: 'london-ikev.ptoserver.com' },
      { profile: 'ai', region: 'AU', city: 'Sydney', hostname: 'sydney-ikev.ptoserver.com' },
    ]);
    assert.deepEqual(snapshot.excluded, [{ profile: 'ai', region: 'US', city: 'Las Vegas', reason: 'city-not-allowed' }]);
    await writeFile(destination, 'previous confirmed snapshot\n');
    const changedPortal = await browser.newPage();
    await changedPortal.setContent(portalPage(true));
    await assert.rejects(collectToFile(changedPortal, destination), /Seattle/);
    assert.equal(await readFile(destination, 'utf8'), 'previous confirmed snapshot\n');
  } finally {
    await browser.close();
    await rm(folder, { recursive: true, force: true });
  }
});

test('expired session sends one official form, latches a failed attempt and ignores a redirected origin', async () => {
  const { signIn } = require('../tools/purevpn_collect.cjs');
  const folder = await mkdtemp(join(tmpdir(), 'member-signin-'));
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    const form = '<form method="post"><input name="loginId"><input name="password" type="password"><button>Login</button></form>';
    await writeFile(join(folder,'membership.json'),JSON.stringify({email:'fixture@example.org',password:'fixture'}),{mode:0o600});
    let sent=0;
    await page.route('**/*', route=>{
      if(route.request().method()==='POST')sent++;
      return route.fulfill({contentType:'text/html',body:form});
    });
    await page.goto('https://example.org/');
    assert.equal(await signIn(page,folder),false);
    await page.goto('https://auth.purevpn.com/login');
    await page.evaluate(()=>document.body.insertAdjacentHTML('beforeend','<iframe src="/recaptcha"></iframe>'));
    assert.equal(await signIn(page,folder),false);
    assert.equal(sent,0);
    await page.locator('iframe').evaluate(el=>el.remove());
    page.waitForURL=async()=>{throw Error('MFA')};
    await assert.rejects(signIn(page,folder),/MFA/);
    assert.equal(await signIn(page,folder),false);
    assert.equal(sent,1);
    await rm(join(folder,'login-required'));
    page.waitForURL=async predicate=>assert.ok(predicate(new URL('https://my.purevpn.com/v2/dashboard/')));
    assert.equal(await signIn(page,folder),true);
    assert.equal(sent,2);
  } finally {
    await browser.close();
    await rm(folder,{recursive:true,force:true});
  }
});

test('dashboard heading appears before region cards', async () => {
  const browser = await chromium.launch();
  const folder = await mkdtemp(join(tmpdir(), 'delayed-'));
  try {
    const page = await browser.newPage();
    await page.setContent(portalPage(false)
      .replace('const regions =', 'setTimeout(() => { const regions =')
      .replace('</script>', '}, 1500);</script>'));
    const result = await collectToFile(page, join(folder, 'catalog.json'), true);
    assert.equal(new Set(result.candidates.map(node => node.country)).size, 6);
    assert.equal(result.candidates.length, 8);
  } finally {
    await browser.close();
    await rm(folder, { recursive: true, force: true });
  }
});
