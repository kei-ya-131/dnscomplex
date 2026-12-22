const {chromium}=require('playwright');
const fs=require('node:fs');
const assert=require('node:assert/strict');
const test=require('node:test');
test('region picker, membership warning, protected transfer and profile editing',async()=>{
 const b=await chromium.launch();
 try{
 const p=await b.newPage();
 const errors=[],payloads=[];
 p.on('pageerror',err=>console.log(err.message)||errors.push(err.message));
 const state={profiles:{r1:{name:'香港',region:'HK',mode:'ipsec',pure:true,host:'hk.example'}},rules:{'example.com':'r1'},health:{r1:{status:'mismatch',country:'SG'}},version:1,conflicts:{},nodes:[{city:'Taipei',region:'TW',hostname:'tw.example'},{city:'Hong Kong',region:'HK',hostname:'hk.example'}],suggestions:{},test:{}};
 await p.route('**/*',r=>{
  if(r.request().url().endsWith('regions')){
    if(r.request().method()==='GET')return r.fulfill({json:state});
    let post=r.request().postDataJSON();payloads.push(post);
    if(post.action==='rules'&&!post.transfer)return r.fulfill({json:{confirm:{'example.com':'r1'}}});
    return r.fulfill({json:{}});
  }
  return r.fulfill({contentType:'text/html; charset=utf-8',body:fs.readFileSync('tools/regions/regions.html','utf8')})
 });
 p.setDefaultTimeout(3000);
 await p.goto('https://gateway.test/');
 await p.getByText(/地區不符，仍放行/).waitFor().catch(async e=>{console.log((await p.locator("body").innerText()).slice(0,260));throw e});
 await p.getByText(/儲存會員帳密/).waitFor();
 await p.getByRole('button',{name:'編輯'}).click();
 assert.equal(await p.locator('#rNodes').inputValue(),'hk.example');
 await p.getByText('取消',{exact:true}).click();
 await p.locator('#rNew').click();
 await p.locator('#rSearch').fill('Taipei');
 assert.equal(await p.locator('[name=region]').inputValue(),'TW');
 await p.locator('[name=title]').fill('台灣');
 await p.getByText('儲存分流').click();
 await p.locator('#rEditor').waitFor({state:'hidden'});
 assert.equal(payloads[0].host,'tw.example');
 await p.locator('#rDomains').fill('example.com');
 p.on('dialog',dialog=>dialog.accept());
 await p.locator('#rAdd').click();
 await p.waitForFunction(()=>document.querySelector('#rDomains').value==='');
 assert.deepEqual(payloads.at(-1).transfer,{'example.com':'r1'});
 state.saved=true;state.login_required=true;
 state.rules['watch.video.example']='r1';
 state.suggestions={'cdn.example.net':{r1:{source:'watch.video.example',count:2,last:50}}};
 await p.locator('#rReload').click();
 await p.getByRole('alert').getByText('處理 PureVPN 登入').waitFor();
 await p.locator('summary').click();
 await p.locator('#rLearning').getByText(/cdn.example.net/).waitFor();
 await p.locator('#rFilter').fill('watch.video.example');
 await p.locator('#rLearning button').first().click();
 assert.equal(await p.locator('#rDomains').inputValue(),'cdn.example.net');
 const entries=['https://media.example.net/path?secret=test','https://media.example.net/movie','data:text/plain,x'].map(url=>({request:{url}}));
 await p.locator('#rHar').setInputFiles({name:'site.har',mimeType:'application/json',buffer:Buffer.from(JSON.stringify({log:{entries}}))});
 await p.getByText(/media.example.net · HAR · 2/).waitFor();
 await p.locator('#rEvidence button').click();
 assert.equal(await p.locator('#rDomains').inputValue(),'cdn.example.net\nmedia.example.net');
 assert.equal(payloads.length,3);
 assert.ok(!(await p.locator('body').innerText()).includes('secret=test'));
 state.login_required=false;
 await p.locator('#rReload').click();
 await p.getByRole('alert').waitFor({state:'hidden'});
 state.groups={'影片網站':['watch.video.example']};
 await p.locator('#rReload').click();
 await p.getByText('編輯群組').click();
 assert.equal(await p.locator('#rGroup').inputValue(),'影片網站');
 await p.locator('#rEvidence button').click();
 await p.getByText('儲存群組').click();
 await p.waitForFunction(()=>document.querySelector('#rGroup').value==='');
 assert.equal(payloads.at(-1).original,'影片網站');
 assert.deepEqual(payloads.at(-1).domains,['watch.video.example','media.example.net']);
 assert.equal(payloads.at(-1).id,'r1');
 assert.deepEqual(errors,[]);
 }finally{await b.close()}
});

test('PureVPN panel resumes authorised view, reconnects without login and closes on collection',async()=>{
 const {execFileSync}=require('node:child_process');
 const html=execFileSync('python3',['-c','from tools.purevpn_server import PAGE;print(PAGE)'],{encoding:'utf8'});
 const b=await chromium.launch();
 try{
  const p=await b.newPage();
  p.setDefaultTimeout(5500);
  let requests=0,posts=0;
  const state={status:'login',viewer:true,authorized:true,saved:true};
  await p.route('**/*',r=>{
   const u=new URL(r.request().url());
   if(r.request().method()==='POST')posts++;
   if(u.pathname==='/purevpn/status')return r.fulfill({json:state});
   if(u.pathname==='/purevpn/novnc/vnc.html'){
    requests++;
    return r.fulfill({contentType:'text/html',body:requests===1?'<html>Disconnected</html>':'<html class="noVNC_connected"></html>'});
   }
   return r.fulfill({contentType:'text/html',body:html});
  });
  await p.goto('https://gateway.test/purevpn/');
  await p.frameLocator('#remote').getByText('Disconnected').waitFor();
  await p.getByText('重新連接登入畫面').click();
  await p.getByText('登入畫面已連接').waitFor();
  assert.equal(requests,2);
  assert.equal(posts,0);
  state.status='collecting';state.viewer=false;state.authorized=false;
  await p.getByText(/登入已確認/).waitFor();
  assert.ok(await p.locator('#remote').isHidden());
  assert.equal(await p.locator('#remote').getAttribute('src'),null);
 }finally{await b.close()}
});
