const assert = require('assert');
const { fixture, loadPage } = require('./helpers');

const visible = (w, sel) => [...w.document.querySelectorAll(sel)]
  .filter(e => w.getComputedStyle(e).display !== 'none').length;

module.exports = async () => {
  for (const name of ['panos-vpn.set', 'panos-vpn.xml']) {
    const { w, d } = await loadPage('fwrra-panos.html', fixture(name));
    assert.ok(d.title.endsWith(' v1.0.13'), 'version in title: ' + d.title);
    assert.notStrictEqual(d.getElementById('tabBar').style.display, 'none', name + ': VPN tab shown');
    assert.strictEqual(d.getElementById('inventoryTabBtn').textContent, 'VPN tunnels');
    d.getElementById('inventoryTabBtn').click();

    const heads = () => [...d.querySelectorAll('#invBody .grp-head')];
    const title = (h) => h.querySelector('.grp-title').textContent;
    assert.deepStrictEqual(heads().map(title), ['t-hq', 't-legacy', 't-default', 'gp-gw']);
    assert.strictEqual(d.querySelectorAll('#invBody .grp.open').length, 0, 'collapsed by default');
    assert.ok(heads().every(h => h.querySelector('.grp-toggle').textContent === '+'));
    const h3 = [...d.querySelectorAll('#invBody h3')].map(x => x.textContent);
    assert.deepStrictEqual(h3, ['Site-to-site IPsec tunnels', 'GlobalProtect gateways', 'IKE gateways', 'Crypto profiles', 'GlobalProtect portals', 'Findings']);

    // expand the weak tunnel
    heads().find(h => title(h) === 't-legacy').click();
    const body = d.querySelector('#invBody .grp.open .grp-body');
    const subs = [...body.querySelectorAll('h4')].map(x => x.textContent);
    assert.deepStrictEqual(subs, ['Settings', 'Networks', 'Access rules', 'Findings']);
    assert.ok(body.textContent.includes('IKEv1 aggressive mode'));
    assert.ok(body.textContent.includes('no PFS'));
    // access rule expands with the risk calculation
    [...body.querySelectorAll('h4')].find(x => x.textContent === 'Access rules').nextSibling.querySelector('tr.rule-row').click();
    assert.ok(d.getElementById('invBody').textContent.includes('Risk calculation'));
    assert.ok(visible(w, '#invBody .grp-head .risk-only') > 0);

    // risk toggle: scores/risk chips hidden, findings stay
    const t = d.getElementById('riskToggle');
    t.checked = false; t.dispatchEvent(new w.Event('change'));
    assert.strictEqual(visible(w, '#invBody .grp-head .risk-only'), 0);
    assert.strictEqual(visible(w, '#invBody td.risk-cell'), 0);
    assert.ok(!d.getElementById('invBody').textContent.includes('Risk calculation'));
    assert.ok(d.getElementById('invBody').textContent.includes('IKEv1 aggressive mode'), 'findings are not scoring');
    assert.strictEqual(d.querySelectorAll('#invBody .grp.open').length, 1, 'expansion survives the toggle');

    // secrets never reach the page
    assert.ok(!d.body.innerHTML.includes('SECRETHASH'));
  }

  // changing the firewall role re-scores the VPN tab's reused access rules too
  const roleCfg = fixture('panos-vpn.set') + [
    'set rulebase security rules gp-out from gp-users',
    'set rulebase security rules gp-out to untrust',
    'set rulebase security rules gp-out source 10.50.0.0/24',
    'set rulebase security rules gp-out destination any',
    'set rulebase security rules gp-out service service-https',
    'set rulebase security rules gp-out action allow',
    '',
  ].join('\n');
  const r = await loadPage('fwrra-panos.html', roleCfg);
  const mainScore = () => [...r.d.querySelectorAll('#ruleTableBody tr.rule-row')].find(tr => tr.textContent.includes('gp-out')).querySelector('.risk-num').textContent;
  const vpnScore = () => {
    r.d.getElementById('inventoryTabBtn').click();
    const n = r.d.querySelectorAll('[data-grp-all="open"]').length;
    for (let i = 0; i < n; i++) r.d.querySelectorAll('[data-grp-all="open"]')[i].click(); // one per groups section
    const tr = [...r.d.querySelectorAll('#invBody tr.rule-row')].find(x => x.textContent.includes('gp-out') && x.querySelector('.risk-num'));
    const s = tr.querySelector('.risk-num').textContent;
    r.d.querySelector('[data-tab="rules"]').click();
    return s;
  };
  const before = mainScore();
  assert.strictEqual(vpnScore(), before);
  const role = r.d.getElementById('roleSelect');
  role.value = role.value === 'internal' ? 'internet-facing' : 'internal';
  role.dispatchEvent(new r.w.Event('change'));
  const after = mainScore();
  assert.notStrictEqual(after, before, 'test precondition: score depends on role');
  assert.strictEqual(vpnScore(), after, 'VPN tab follows the role change');

  // CSV export of the VPN tab
  const g = await loadPage('fwrra-panos.html', fixture('panos-vpn.set'));
  let csv = '';
  g.w.Blob = function (p) { csv = p.join(''); };
  g.w.URL.createObjectURL = () => 'x'; g.w.URL.revokeObjectURL = () => {};
  g.w.HTMLAnchorElement.prototype.click = function () {};
  g.d.getElementById('inventoryTabBtn').click();
  g.d.getElementById('exportBtn').click();
  assert.ok(csv.includes('# t-legacy / Findings'), csv.slice(0, 200));
  assert.ok(csv.includes('Tunnel,Level,Finding'));
  assert.ok(csv.includes('# gp-gw / Client configs') && csv.includes('Gateway,Config,'));
  assert.ok(csv.includes('# Crypto profiles') && csv.includes('# Findings'));
  assert.ok(!csv.includes('SECRETHASH'));

  // HTML in a tunnel name is rendered as text
  const evil = fixture('panos-vpn.set') + 'set network tunnel ipsec <img/src=x/onerror=1> tunnel-interface tunnel.1\n';
  const e = await loadPage('fwrra-panos.html', evil);
  e.d.getElementById('inventoryTabBtn').click();
  assert.strictEqual(e.d.querySelectorAll('#invBody img').length, 0);
  assert.ok(e.d.getElementById('invBody').textContent.includes('<img/src=x/onerror=1>'));

  // a PAN-OS config without VPN objects: no tab
  const plainPan = 'set zone trust network layer3 [ ethernet1/2 ]\nset rulebase security rules r1 from trust\nset rulebase security rules r1 to trust\nset rulebase security rules r1 action allow\n';
  const n = await loadPage('fwrra-panos.html', plainPan);
  assert.strictEqual(n.d.getElementById('tabBar').style.display, 'none');
};
