// Real browser workflow; run after npm ci and npx playwright install chromium.
const {chromium}=require('playwright');
const {spawn}=require('node:child_process');
const {randomBytes}=require('node:crypto');
const {mkdirSync,writeFileSync}=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const root=path.resolve(__dirname,'../..');
const temp=process.env.SX_TEST_WORK || path.join(root,'.test-work');
mkdirSync(temp,{recursive:true});
const token=randomBytes(32).toString('hex');
const api=spawn(process.env.SX_PYTHON||'python',['-m','uvicorn','sentinelx.api:create_app','--factory','--host','127.0.0.1','--port','18080'],{cwd:path.join(root,'backend'),windowsHide:true,env:{...process.env,DATABASE_URL:'sqlite:///'+path.join(temp,'browser-'+Date.now()+'.db').replaceAll('\\','/'),SX_ADMIN_TOKEN:token,SX_VIEWER_TOKEN:randomBytes(32).toString('hex'),SX_ANALYST_TOKEN:randomBytes(32).toString('hex')},stdio:'pipe'});
const ui=spawn(process.execPath,[path.join(root,'frontend/node_modules/next/dist/bin/next'),'start','--hostname','127.0.0.1','--port','3000'],{cwd:path.join(root,'frontend'),windowsHide:true,env:{...process.env,NEXT_TELEMETRY_DISABLED:'1'},stdio:'pipe'});
let logs='';for(const child of [api,ui]) {child.stdout.on('data',d=>logs+=d);child.stderr.on('data',d=>logs+=d);}
async function ready(url){for(let i=0;i<60;i++){try{if((await fetch(url)).ok)return;}catch{}await new Promise(r=>setTimeout(r,500));}throw Error('Server not ready: '+url+'\n'+logs);}
(async()=>{let browser;const results=[];try{
 await ready('http://127.0.0.1:18080/health');await ready('http://127.0.0.1:3000');
 browser=await chromium.launch({headless:true,...(process.env.SX_BROWSER_CHANNEL?{channel:process.env.SX_BROWSER_CHANNEL}:{})});
 const page=await browser.newPage({viewport:{width:1500,height:1000}});const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto('http://127.0.0.1:3000');await page.getByLabel('Access token').fill(token);await page.getByRole('button',{name:'Connect / refresh'}).click();
 await page.getByText('No incidents yet. Run the detection lab.').waitFor();results.push('Empty state and authenticated connection');
 await page.getByRole('button',{name:'Detection lab',exact:true}).click();await page.getByRole('button',{name:'Run controlled exercise'}).click();await page.getByText('All scenario expectations passed',{exact:false}).waitFor();results.push('Synthetic lifecycle persisted and displayed');
 await page.getByRole('button',{name:'Investigation',exact:true}).click();await page.getByRole('heading',{name:'Competing hypotheses'}).waitFor();assert.equal(await page.locator('.hypotheses article').count(),3);
 await page.locator('.ref').first().click();await page.getByRole('heading',{name:'Evidence inspector'}).waitFor();assert.match(await page.locator('.detail pre').innerText(),/raw_base64/);results.push('Three hypotheses and evidence provenance drilldown');
 await page.getByRole('button',{name:'Close',exact:true}).click();await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:path.join(root,'reports/console-desktop.png'),fullPage:false});
 await page.getByRole('button',{name:'Rule regression',exact:true}).click();await page.getByRole('button',{name:'Save candidate & rerun fixtures'}).click();await page.getByRole('heading',{name:'Measured result'}).waitFor();assert.match(await page.locator('pre').innerText(),/"promotion_allowed": false/);results.push('Candidate regression blocks eligibility');
 await page.getByRole('button',{name:'Integrity & audit',exact:true}).click();await page.getByRole('button',{name:'Verify all records'}).click();await page.getByRole('heading',{name:'Measured result'}).waitFor();assert.match(await page.locator('pre').innerText(),/"valid": true/);results.push('Ledger verification from console');
 await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));await page.screenshot({path:path.join(root,'reports/console-mobile.png'),fullPage:true});results.push('Mobile width without horizontal overflow');
 assert.deepEqual(errors,[]);writeFileSync(path.join(root,'reports/browser-tests.json'),JSON.stringify({passed:results,consoleErrors:errors},null,2));console.log(JSON.stringify({passed:results},null,2));
}catch(e){console.error(e);process.exitCode=1;}finally{if(browser)await browser.close();api.kill();ui.kill();}})();
