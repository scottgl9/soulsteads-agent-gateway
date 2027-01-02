'use strict';
// Exercise the operator console with inert DOM nodes and local responses.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const source = name => readFileSync(join(__dirname, '../src/console/' + name), 'utf8');
const app = source('app.js');
function section(start, end) {
  const a = app.indexOf(start);
  const b = app.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a);
  return app.slice(a, b);
}
const ctx = {assert, URL, URLSearchParams, console};
vm.runInNewContext(`
const nodes = new Map();
const $ = id => {
  if (!nodes.has(id)) nodes.set(id, {focus(){}, addEventListener(){}});
  return nodes.get(id);
};
let session = {role: 'owner'}, data = {routes: [{name:'supplies',wallet:{}}]};
let previewVersion = 0, previewTrigger, currentPreview;
const notice = () => {};
const element = (tag, textContent) => ({tag, textContent});
const row = () => ({isConnected:true, children:[], append(node){this.children.push(node)}});
const button = (label, click) => ({label, click, replaceWith(...items){this.replaced = items}});
const entry = {agent:'buyer', id:'order_for_fixture', state:'succeeded', route:'supplies', checkout_available:true};
let response, reads = [];
const api = async (context, path) => {reads.push(path); return response;};
` + section('function checkoutAmount(', 'function render(')
  + section('async function inspect(', 'async function mutate(')
  + source('operations.js') + `
(async () => {
  const quote = {checkout:{item:'Notebook',currency:'usd'},total_minor:2500,quantity:2};
  response = {route:'supplies',body:JSON.stringify(quote)};
  await inspect('test',{},1);
  assert.match($('preview').textContent,/USD 25.00/);
  assert.match($('preview').textContent,/owner must complete payment/);
  assert.match($('preview').textContent,/Notebook/);
  data.routes = [{name:'github',posting:{}}];
  response = {route:'github',body:JSON.stringify({text:'<review this>'})};
  await inspect('test',{},2);
  assert.match($('preview').textContent,/Publish this exact message/);
  assert.match($('preview').textContent,/<review this>/);
  assert.equal(receiptItem({role:'operator'},entry).children.length,0);
  assert.equal(receiptItem(session,{...entry,checkout_available:false}).children.length,0);
  const reveal = receiptItem(session,entry).children[0];
  response = {url:'https://other.example.com/c/pay/cs_test_abc',expires:Date.now()/1000+900,
    order:{merchant:'acct_example',quantity:2,item:'Notebook',currency:'usd',total_minor:2500}};
  await reveal.click();
  assert.equal(reveal.replaced,undefined);
  response.url = 'https://checkout.stripe.com/c/pay/cs_test_abc';
  const old = receiptItem(session,entry).children[0];
  const pending = old.click();
  session = {role:'owner'};
  await pending;
  assert.equal(old.replaced,undefined);
  const current = receiptItem(session,entry).children[0];
  await current.click();
  assert.equal(reads.at(-1),'/v1/operations/buyer/order_for_fixture/checkout');
  const [summary,link] = current.replaced;
  assert.match(summary.textContent,/2 × Notebook · USD 25.00/);
  assert.equal(link.tag,'a');
  assert.equal(link.href,response.url);
  assert.equal(link.target,'_blank');
  assert.equal(link.rel,'noopener noreferrer');
  console.log('Controlled action previews and checkout links passed.');
})()
`, ctx).catch(error => { console.error(error); process.exitCode=1; });
