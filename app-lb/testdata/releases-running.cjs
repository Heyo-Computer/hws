// What the release console shows while something is running. API fixtures only,
// never a live deployment. Usage: PLAYWRIGHT_MODULE=<playwright> node <this file>
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const root = path.resolve(__dirname, '../..');
(async () => {
  const browser = await chromium.launch({headless:true});
  try {
    const page = await browser.newPage({viewport:{width:1440,height:1000}});
    const errors = [], posts = [], dialogs = [];
    page.on('pageerror', error => errors.push(error.message));
    let accept = true, cancelError = '', joined = false, polls = 0, unavailable = false;
    page.on('dialog', dialog => { dialogs.push(dialog.message()); return accept ? dialog.accept() : dialog.dismiss(); });
    const sha = 'c'.repeat(40), other = 'd'.repeat(40), now = Date.parse('2026-01-01T12:00:00Z');
    const api = {service:'api',repository:'repo',mode:'manual',requires:[],configured:true,state:{},history:[],requests:[]};
    const worker = {service:'worker',repository:'repo',mode:'manual',requires:[],configured:true,state:{},history:[],requests:[]};
    const releases = [{id:'kept',name:'kept',repository:'repo',created_at:'2026-01-01T00:00:00Z',manifest:{retained:true,revision:'a'.repeat(40),components:{api:{}}}}];
    const builds = [];
    const request = () => ({request_id:'request-1',build_id:'build-1',revision:sha,status:'building',build_status:'building',cancellable:true,runs:['run-build'],actor:'operator',created_at:'2026-01-01T11:48:00Z'});
    await page.route('https://panel.test/**', async route => {
      const asked = route.request(), url = new URL(asked.url());
      if (url.pathname.startsWith('/api/releases/')) {
        const resource = url.pathname.split('/').pop();
        if (unavailable) return route.fulfill({status:503,json:{error:'CI unavailable'}});
        if (asked.method() === 'POST') {
          posts.push({resource,data:asked.postDataJSON()});
          if (resource === 'release-promotions') { api.requests = [request()]; return route.fulfill({status:202,json:{...request(),joined}}); }
          if (resource === 'release-cancellations') {
            if (cancelError) return route.fulfill({status:400,json:{error:cancelError}});
            api.requests = [{...request(),status:'cancelled',cancellable:false,error:'cancelled by operator'}];
          }
          return route.fulfill({json:{}});
        }
        if (resource === 'release-environments') polls++;
        return route.fulfill({json:resource === 'releases' ? {releases} : resource === 'release-environments' ? {ci_url:'https://ci.example.com',environments:[{name:'stage',repository:'repo',mode:'manual',services:[]},{name:'production',repository:'repo',mode:'manual',services:[api,worker]}]} : {builds}});
      }
      if (url.pathname.startsWith('/__ui/')) return route.fulfill({path:path.join(root,'ui',url.pathname.slice(6))});
      return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(root,'app-lb/src/releases.html'),'utf8').replace('{{HTML_ATTRS}}','data-theme="dark"').replace('{{WHO}}','operator@example.test')});
    });
    const settled = () => page.waitForFunction(() => !document.querySelector('#refresh').disabled);
    const tick = async ms => { const before = polls; await page.clock.fastForward(ms); await page.waitForTimeout(150); return polls - before; };
    const screenshot = async name => { if (process.env.SCREENSHOT_DIR) await page.screenshot({path:path.join(process.env.SCREENSHOT_DIR,name+'.png')}); };
    const deployButton = page.locator('#deploy-revision button'), banner = page.locator('#activity .running');
    await page.clock.install({time:now});
    await page.goto('https://panel.test/releases'); await settled();
    await page.selectOption('#environment','production');
    assert(await page.locator('#activity').isHidden());
    assert.equal(await page.title(),'Releases · Heyo control panel');

    // Deploying a revision puts it at the top and closes the way to a second one.
    await page.locator('#deploy-revision input').fill(sha); await deployButton.click();
    await page.locator('#confirm').click(); await settled();
    assert.equal(posts.length,1);
    assert.equal(await banner.count(),1);
    const text = await banner.innerText();
    for (const part of ['Building api → production',sha.slice(0,12),'started 12 min ago','operator','deploys automatically']) assert(text.includes(part),`${part} missing from: ${text}`);
    assert.equal(await banner.getByRole('link').getAttribute('href'),'https://ci.example.com/runs/run-build');
    assert.match(await page.title(),/^● Building api/);
    assert(await deployButton.isDisabled());
    assert.match(await page.locator('#deploy-blocked').innerText(),/already on its way/);
    assert.match(await page.locator('#service-releases tbody tr').first().innerText(),/Building, then deploying/);
    await page.locator('#deploy-revision').evaluate((form,value) => { form.elements.revision.value = value; form.dispatchEvent(new Event('submit',{bubbles:true,cancelable:true})); },other);
    assert.equal(await page.locator('#confirmation').evaluate(d => d.open),false);
    await screenshot('building');
    // It stays in view on scrolling, and for another service or environment.
    await page.evaluate(() => window.scrollTo(0,400));
    assert((await banner.boundingBox()).y >= 0);
    await page.evaluate(() => window.scrollTo(0,0));
    await page.selectOption('#service','worker');
    assert(await banner.isVisible()); assert(await deployButton.isEnabled());
    await page.selectOption('#environment','stage'); assert(await banner.isVisible());
    await page.selectOption('#environment','production'); await page.selectOption('#service','api');
    // A retained version, such as a rollback, stays possible, with a warning.
    await page.locator('#catalog [data-release="kept"]').click();
    assert.match(await page.locator('#confirm-body').innerText(),/will deploy after this one/);
    await page.locator('#cancel').click();

    // It follows along by itself, without disturbing a form being filled in.
    await page.locator('#deploy-revision input').fill('abc');
    assert.equal(await tick(10000),1);
    assert.equal(await page.locator('#deploy-revision input').inputValue(),'abc');
    api.requests[0].build_status = 'ready'; await tick(10000);
    assert.match(await banner.innerText(),/Built, waiting to deploy/);

    // Dismissed, refused and accepted cancellations.
    accept = false; await banner.getByRole('button',{name:'Cancel deployment'}).click();
    assert.equal(posts.length,1);
    api.requests[0].build_status = 'building'; accept = true; await page.locator('#refresh').click(); await settled();
    cancelError = 'this revision is already deploying in run x';
    await banner.getByRole('button',{name:'Cancel build'}).click(); await settled();
    assert.match(await page.locator('#message').innerText(),/already deploying/);
    cancelError = ''; await banner.getByRole('button',{name:'Cancel build'}).click(); await settled();
    assert.deepEqual(posts.at(-1),{resource:'release-cancellations',data:{environment:'production',service:'api',request_id:'request-1'}});
    assert.match(dialogs.at(-1),/will not be deployed/);
    assert.match(await page.locator('#message').innerText(),/Cancelled/);
    assert(await page.locator('#activity').isHidden()); assert(await deployButton.isEnabled());
    assert.match(await page.locator('#requests').innerText(),/cancelled/);

    // Someone else got there first: say so instead of pretending to start one.
    joined = true; await page.locator('#deploy-revision input').fill(sha); await deployButton.click();
    await page.locator('#confirm').click(); await settled();
    assert.match(await page.locator('#message').innerText(),/No second deployment was started/);
    const ids = posts.filter(p => p.resource === 'release-promotions').map(p => p.data.request_id);
    assert.notEqual(ids[0],ids[1]);

    // A rollout is shown target by target. Stopping one belongs to its CI run.
    api.requests = []; api.state = {active_run:'run-deploy'};
    api.history = [{run_id:'run-deploy',revision:sha,status:'running',created_at:'2026-01-01T12:00:00Z',deployments:[{service:'api-one',status:'passed'},{service:'api-two',status:'submitted'}]}];
    await tick(10000);
    assert.match(await banner.innerText(),/Deploying api → production/);
    assert.match(await banner.innerText(),/api-one · passed/);
    assert.equal(await banner.getByRole('button').count(),0);
    assert.equal(await banner.getByRole('link').getAttribute('href'),'https://ci.example.com/runs/run-deploy');
    assert(await deployButton.isDisabled());
    await screenshot('deploying');
    await page.setViewportSize({width:390,height:844});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await screenshot('deploying-mobile');
    await page.setViewportSize({width:1440,height:1000});

    // A candidate build runs too; a submission's own bookkeeping does not count.
    api.state = {}; api.history = [];
    builds.push({id:'b1',name:'candidate',status:'building',created_by:'operator',revision:other,repository:'repo',policy:{components:{worker:{}}},runs:{'worker.yml':'run-candidate'},created_at:'2026-01-01T12:00:00Z'},{id:'b2',name:'submitted',status:'building',created_by:'submission',revision:other,repository:'repo',policy:{components:{worker:{}}}});
    await tick(10000);
    assert.equal(await banner.count(),1);
    assert.match(await banner.innerText(),/Building candidate worker/);
    builds.length = 0; await tick(10000);
    assert(await page.locator('#activity').isHidden());
    // Idle pages ask less often. A failed poll says so and keeps trying.
    assert.equal(await tick(10000),0); assert.equal(await tick(20000),1);
    unavailable = true; await tick(30000);
    assert.match(await page.locator('#updated').innerText(),/Could not refresh/);
    unavailable = false; assert.equal(await tick(30000),1);
    // A ci without cancellation support offers no button that cannot work.
    api.requests = [{...request(),cancellable:undefined,runs:undefined}]; await tick(30000);
    assert(await banner.isVisible()); assert.equal(await banner.getByRole('button').count(),0);
    assert.deepEqual(errors,[]);
    console.log('PASS: running builds and rollouts, cancellation, duplicate prevention and self-refresh. APIs are fixtures.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
