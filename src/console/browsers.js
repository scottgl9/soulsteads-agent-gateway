'use strict';

let browserGeneration = 0;
let changingBrowser = false;
const browserModes = {personal: 'Personal', fixed: 'Fixed site', inspect_only: 'Inspect only', signed_in_read: 'Signed-in read'};

function resetBrowsers() {
  browserGeneration++;
  changingBrowser = false;
  for (const id of ['browser-counts', 'browser-status', 'browser-grants', 'browser-policies']) $(id).replaceChildren();
}

// Review the closed response shape, not its configured permitted values or
// any returned data. Contracts have already been validated by Gateway.
function responseScope(contract) {
  function field(rule) {
    if (Array.isArray(rule)) return [...new Set(rule.map(value => typeof value))].join(' or ');
    if (rule.object) return fields(rule.object);
    return {items: field(rule.array.items), max_items: rule.array.max_items};
  }
  function fields(rules) {
    return Object.fromEntries(Object.entries(rules).map(([name, rule]) => [name, field(rule)]));
  }
  return contract ? JSON.stringify(fields(contract)) : 'Unavailable';
}

function browserPolicy(policy) {
  const grid = element('dl');
  grid.className = 'browser-policy';
  function add(label, description) {
    grid.append(element('dt', label), element('dd', description));
  }
  add('Browser', `${browserModes[policy.mode]} · ${policy.site_id}`);
  if (policy.mode === 'personal') {
    for (const [name, url] of Object.entries(policy.pages)) add(name, url);
    for (const [name, url] of Object.entries(policy.follow)) add(`Follow · ${name}`, url);
    const search = policy.search;
    add('Search', search ? `${search.url} · ${search.parameter} must match ${search.query_pattern}` : 'Disabled');
    const publish = Object.entries(policy.publish);
    if (!publish.length) add('Publishing', 'Disabled');
    for (const [name, route] of publish) {
      add(`Publish · ${name}`, `POST ${route.destination}${route.vault_binding ? ' · Vault authentication' : ''}`);
      add('Allowed fields and values', JSON.stringify(route.request));
      add('Publishing response scope', responseScope(route.response));
    }
    const reads = Object.entries(policy.autofill);
    if (!reads.length) add('Vault reads', 'Disabled');
    for (const [name, route] of reads) {
      add(`Vault · ${name}`, `GET ${route.destination}`);
      add('Vault response scope', responseScope(route.response));
    }
  } else if (policy.mode === 'signed_in_read') {
    add(policy.route, `GET ${policy.destination}`);
  } else {
    add('Worker', policy.mode === 'fixed' ? 'Verify the start page and network restrictions on the worker host. Interaction is enabled.' : 'Only open, snapshot and close are available.');
  }
  return grid;
}

function browserGrant(item, policy) {
  const controls = element('div');
  controls.className = 'actions';
  const entry = element('li');
  const heading = element('div');
  heading.className = 'browser-heading';
  const badge = element('span', item.state === 'stale' ? 'Policy changed' : item.state);
  badge.className = 'badge ' + item.state;
  heading.append(element('strong', item.workload), badge, element('span', item.site_id));
  if (['active', 'pending'].includes(item.state)) {
    heading.append(element('span', 'Expires ' + new Date(item.expires_at * 1000).toLocaleString()));
  }
  entry.append(heading);
  const current = policy?.scope === item.scope;
  const review = element('details');
  review.append(element('summary', item.state === 'pending' ? 'Review request' : 'View access'));
  const pin = element('code', item.fingerprint);
  pin.className = 'certificate-fingerprint';
  review.append(element('p', 'Workload certificate SHA-256'), pin);
  if (current) review.append(browserPolicy(policy));
  else review.append(element('p', 'This policy has changed or was removed. Revoke the old grant before requesting access again.'));
  if (item.state === 'pending' && current) {
    const check = element('input');
    check.type = 'checkbox';
    const label = element('label');
    label.append(check, document.createTextNode(' I verified the certificate fingerprint and reviewed these permissions.'));
    const approve = button('Approve for 1 hour', () => decideBrowser(item, 'approve'), 'primary');
    approve.disabled = true;
    check.addEventListener('change', () => { approve.disabled = !check.checked; });
    review.append(label);
    controls.append(approve);
  }
  if (['pending', 'active', 'stale'].includes(item.state)) {
    const action = item.state === 'pending' ? 'Reject request' : 'Revoke access';
    controls.append(button(action, () => {
      if (window.confirm(`${action} for ${item.workload} on ${item.site_id}?`)) decideBrowser(item, 'revoke');
    }, 'danger'));
  }
  review.append(controls);
  entry.append(review);
  return entry;
}

async function loadBrowsers(context) {
  if (context?.role !== 'owner') return;
  const generation = ++browserGeneration;
  const [policies, grants] = await Promise.all([api(context, '/v1/browser/policies'), api(context, '/v1/browser/access')]);
  if (context !== session || generation !== browserGeneration) return;
  const configured = Object.entries(policies);
  const states = ['pending', 'active', 'stale', 'expired', 'revoked'];
  for (const item of grants) {
    if (item.state !== 'revoked' && item.expires_at * 1000 <= Date.now()) item.state = 'expired';
    if (['pending', 'active'].includes(item.state) && policies[item.workload]?.scope !== item.scope) item.state = 'stale';
  }
  grants.sort((a, b) => states.indexOf(a.state) - states.indexOf(b.state));
  const metrics = [['Pending review', grants.filter(g => g.state === 'pending').length],
    ['Active grants', grants.filter(g => g.state === 'active').length], ['Configured', configured.length]];
  $('browser-counts').replaceChildren(...metrics.map(([label, count]) => {
    const metric = element('div');
    metric.append(element('strong', count), element('span', label));
    return metric;
  }));
  list('browser-grants', grants, 'No browser access requests.', item => browserGrant(item, policies[item.workload]));
  list('browser-policies', configured, 'No browsers configured. Set GATEWAY_BROWSER_CONFIG on the Gateway host.', ([agent, policy]) => {
    const item = element('li');
    const details = element('details');
    details.append(element('summary', `${agent} · ${browserModes[policy.mode]} · ${policy.site_id}`), browserPolicy(policy));
    item.append(details);
    return item;
  });
  $('browser-status').textContent = '';
}

async function decideBrowser(item, decision) {
  const context = session;
  if (context?.role !== 'owner' || changingBrowser) return;
  changingBrowser = true;
  const status = $('browser-status');
  let saved = false;
  try {
    await api(context, '/v1/browser/access/' + encodeURIComponent(item.fingerprint),
      sendJson('POST', {revision: item.revision, decision}));
    if (session !== context) return;
    saved = true;
    await loadBrowsers(context);
    if (session === context) {
      status.textContent = decision === 'approve' ? `Access approved for ${item.workload}.` : `Access removed for ${item.workload}.`;
      $('browser-refresh').focus();
    }
  } catch (error) {
    if (session === context) {
      $('browser-grants').replaceChildren();
      $('browser-counts').replaceChildren();
      status.textContent = saved ? 'Decision saved. Refresh browsers to see the latest grants.'
        : error.message + ' Refresh browsers to check the current state.';
    }
  } finally {
    if (session === context) changingBrowser = false;
  }
}

$('browser-refresh').addEventListener('click', async () => {
  const context = session;
  try { await loadBrowsers(context); }
  catch (error) { if (context === session) $('browser-status').textContent = error.message; }
});
