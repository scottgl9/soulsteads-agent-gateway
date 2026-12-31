'use strict';
// Dependency-free synthetic DOM/transport unit fixture. No Gateway, provider,
// key issuance, approval mutation, credential or browser is used.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const app = readFileSync(join(__dirname,'../src/console/app.js'),'utf8');
const html = readFileSync(join(__dirname,'../src/console/index.html'),'utf8');
assert.match(html,/id="approval-snapshot" role="status"/);
assert.match(html,/id="refresh-approvals"[^>]*>Refresh approval queue/);
const section = (start,end) => {
  const a=app.indexOf(start), b=app.indexOf(end,a+start.length);
  assert.ok(a>=0&&b>a,`Source section not found: ${start}`);
  return app.slice(a,b);
};
const fixture = `
let session = {}, data = null, currentPreview = null, previewTrigger = null, previewVersion = 0, busy = false;
let rows = [], notices = [], reads = [], writes = [], held = null, snapshots = 0;
const first = 'synthetic-identifier-one', second = 'synthetic-identifier-two';
const makeItem = id => ({id, agent:'fixture-agent', route:'fixture-review', method:'POST',
  approved:false, stale_policy:false, approvals_recorded:0, approvals_required:1, expires_in_seconds:30});
const items = [makeItem(first), makeItem(second)];
const nodes = new Map();
const $ = id => {
  if (!nodes.has(id)) nodes.set(id,{textContent:'',hidden:false,disabled:false,focus(){},addEventListener(_,fn){this.click=fn;}});
  return nodes.get(id);
};
const window = {confirm:()=>false};
const notice = message => notices.push(message);
const button = (_,click) => click;
const row = (title,detail,click) => ({title,detail,click});
const list = (id, records, empty, render) => { if (id==='approval-list') rows=records.map(render); };
const mutate = (...args) => {writes.push(args);};
async function api(_,path) {
  reads.push(path);
  const item=items.find(item=>path.endsWith('/'+item.id));
  if (held) await held;
  return {...item, destination:'https://fixture.invalid/review?redacted-marker#fragment-marker',
    body:item.id===second?'second-fixture-body':'first-fixture-body'};
}
async function refresh() { snapshots++; renderQueue({approvals:[...items].reverse(),keys:[]}); }
function renderQueue(inventory) { data=inventory;
` + section("  clearPreview();\n  $('approval-count')","  const keyList =") + `\n}\n`
+ section('function clearPreview(','function clearKey(')
+ section('async function inspect(','async function mutate(')
+ section("$('approve').addEventListener", "$('close-preview').addEventListener")
+ section('async function refreshInventory(', "window.addEventListener('pagehide'")
+ `\n(async()=>{
  renderQueue({approvals:items,keys:[]});
  assert.equal(rows.length,2);
  assert.match($('approval-snapshot').textContent,/snapshot only/);
  assert.equal($('approval-count').textContent,'2 active at refresh');
  assert.match(rows[0].title,/^Request 1 /);
  assert.match(rows[1].title,/^Request 2 /);
  for (const line of rows.map(({title,detail})=>title+' '+detail)) {
    assert.match(line,/remaining at refresh/);
    for (const text of [first,second,'fixture-body','https://','redacted-marker','fragment-marker']) assert.ok(!line.includes(text));
  }
  await rows[1].click({currentTarget:{}});
  assert.equal($('detail-title').textContent,'Request 2 preview');
  assert.match($('preview').textContent,/second-fixture-body/);
  assert.doesNotMatch($('preview').textContent,/first-fixture-body/);
  $('approve').click(); $('deny').click();
  assert.deepEqual(notices.slice(-2),['Approval cancelled. No decision was recorded.','Denial cancelled. No decision was recorded.']);
  assert.equal(writes.length,0);
  await $('refresh-approvals').click();
  assert.equal(snapshots,1);
  assert.equal(notices.at(-1),'Approval queue refreshed.');
  assert.equal($('approval-detail').hidden,true);
  assert.equal($('preview').textContent,'');
  assert.equal($('detail-title').textContent,'Request preview');
  assert.equal(currentPreview,null);
  await rows[0].click({currentTarget:{}});
  assert.equal($('detail-title').textContent,'Request 1 preview');
  assert.match($('preview').textContent,/second-fixture-body/);
  let release;
  held=new Promise(resolve=>release=resolve);
  const stale=rows[1].click({currentTarget:{}});
  await $('refresh-approvals').click();
  release(); await stale;
  assert.equal($('approval-detail').hidden,true);
  assert.equal($('preview').textContent,'');
  assert.equal(currentPreview,null);
  assert.equal(writes.length,0);
  console.log('Approval queue UI fixture passed: labels, redaction, cancellation, reordering, refresh and delayed preview invalidation.');
})()`;
vm.runInNewContext(fixture,{assert,console}).catch(error=>{console.error(error);process.exitCode=1;});
