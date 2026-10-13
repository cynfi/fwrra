const assert = require('assert');
const { loadVendor, fixture, plain, domParserGlobals } = require('./helpers');

const ct = (c) => (c && typeof c === 'object') ? c.text : c;
const tone = (c) => (c && typeof c === 'object') ? c.tone : undefined;

function findingsOf(group) {
  const s = group.sections.find(x => x.id === 'findings');
  return s ? s.rows.map(r => `${ct(r.cells.level)}|${ct(r.cells.finding)}`) : [];
}
const hasF = (list, level, re) => list.some(x => x.startsWith(level + '|') && re.test(x.slice(level.length + 1)));

module.exports = async () => {
  const pan = loadVendor('fwrra-panos.html', 'panos', domParserGlobals());
  assert.strictEqual(typeof pan.buildInventory, 'function', 'PAN-OS must register buildInventory');
  const cfg = pan.parse(fixture('panos-vpn.set'));
  const inv = plain(pan.buildInventory(cfg, {}));

  assert.strictEqual(inv.title, 'VPN tunnels');
  assert.deepStrictEqual(inv.sections.map(s => s.id),
    ['site-to-site', 'globalprotect', 'ike-gateways', 'crypto-profiles', 'gp-portals', 'findings']);

  // ---- site-to-site groups ----
  const s2s = inv.sections[0];
  assert.strictEqual(s2s.heading, 'Site-to-site IPsec tunnels');
  assert.strictEqual(s2s.groupLabel, 'Tunnel');
  assert.deepStrictEqual(s2s.groups.map(g => g.title), ['t-hq', 't-legacy', 't-default']);
  const tg = (t) => s2s.groups.find(g => g.title === t);
  const sec = (g, id) => g.sections.find(s => s.id === id);
  const setting = (g, name) => { const r = sec(g, 'settings').rows.find(x => ct(x.cells.name) === name); return r && r.cells.value; };

  // strong, route-based tunnel
  const hq = tg('t-hq');
  assert.deepStrictEqual(hq.sections.map(s => s.id), ['settings', 'networks', 'access', 'findings']);
  const hqSum = hq.summary.map(ct).join(' | ');
  for (const part of ['peer: 198.51.100.10', 'IKEv2', 'zone: vpn-hq', '2 networks', '1 warning']) {
    assert.ok(hqSum.includes(part), `t-hq summary has "${part}": ${hqSum}`);
  }
  assert.ok(hq.summary.some(c => c.risk === true && /^highest risk: \d+/.test(ct(c))), 'risk chip flagged risk:true');
  assert.strictEqual(ct(setting(hq, 'IKE gateway')), 'gw-hq');
  assert.strictEqual(ct(setting(hq, 'Authentication')), 'certificate');
  assert.strictEqual(ct(setting(hq, 'IKE encryption')), 'aes-256-cbc');
  assert.strictEqual(ct(setting(hq, 'ESP encryption')), 'aes-256-gcm');
  assert.strictEqual(ct(setting(hq, 'PFS (DH group)')), 'group20');
  assert.strictEqual(ct(setting(hq, 'Zone')), 'vpn-hq');
  const hqNets = sec(hq, 'networks').rows.map(r => `${ct(r.cells.type)}|${ct(r.cells.remote)}`);
  assert.deepStrictEqual(hqNets, ['route|172.16.0.0/16', 'route|172.17.0.0/16'], 'virtual-router + logical-router routes');
  // access rules = the main table's scored rows for that zone
  const main = pan.buildRuleset(cfg, {}).filter(r => r.type === 'rule');
  const hqRules = sec(hq, 'access').ruleRows;
  assert.deepStrictEqual(hqRules.map(r => r.aclName), ['hq-in', 'hq-out']);
  for (const r of hqRules) {
    const m = main.find(x => x.aclName === r.aclName);
    assert.strictEqual(r.scored.score, m.scored.score, 'reused, not re-scored');
    assert.ok(r.id >= 100000);
  }
  const hqF = findingsOf(hq);
  assert.ok(!hqF.some(x => x.startsWith('warn|') && /profile/.test(x)), 'strong crypto has no crypto warnings: ' + hqF.join(' ; '));
  assert.ok(hasF(hqF, 'warn', /rule hq-in allows destination any/));
  assert.ok(hasF(hqF, 'info', /1 rule uses zone any and also applies/));

  // weak, policy-based tunnel
  const lg = tg('t-legacy');
  const lgSum = lg.summary.map(ct).join(' | ');
  assert.ok(lgSum.includes('peer: dynamic') && lgSum.includes('IKEv1') && lgSum.includes('2 networks'), lgSum);
  assert.ok(lgSum.includes('10 warnings'), lgSum);
  assert.strictEqual(tone(setting(lg, 'IKE encryption')), 'warn');
  assert.strictEqual(ct(setting(lg, 'Exchange mode')), 'aggressive');
  assert.strictEqual(tone(setting(lg, 'Exchange mode')), 'warn');
  assert.strictEqual(ct(setting(lg, 'PFS (DH group)')), 'no-pfs');
  assert.deepStrictEqual(sec(lg, 'networks').rows.map(r => `${ct(r.cells.type)}|${ct(r.cells.local)}|${ct(r.cells.remote)}|${ct(r.cells.protocol)}`),
    ['proxy-ID p1|10.0.0.0/24|192.168.50.0/24|any', 'proxy-ID p2|0.0.0.0/0|192.168.51.0/24|any']);
  assert.deepStrictEqual(sec(lg, 'access').ruleRows.map(r => r.aclName), ['legacy-in']);
  const lgF = findingsOf(lg);
  for (const re of [
    /IKE profile weak-ike: encryption 3des is weak/, /IKE profile weak-ike: hash sha1 is weak/,
    /IKE profile weak-ike: DH group2 is weak/, /IKE profile weak-ike: lifetime 48 h exceeds 24 h/,
    /IKE gateway gw-legacy: IKEv1 aggressive mode/, /IKE gateway gw-legacy: dynamic peer with pre-shared key/,
    /IPsec profile weak-ipsec: ESP encryption 3des is weak/, /IPsec profile weak-ipsec: ESP authentication sha1 is weak/,
    /IPsec profile weak-ipsec: no PFS/, /IPsec profile weak-ipsec: lifetime 24 h exceeds 8 h/,
  ]) assert.ok(hasF(lgF, 'warn', re), 'missing warn ' + re + ' in ' + lgF.join(' ; '));
  for (const re of [
    /IKE gateway gw-legacy: IKEv1 in use/, /IKE gateway gw-legacy: pre-shared-key authentication/,
    /IKE gateway gw-legacy: dynamic peer address/, /IKE gateway gw-legacy: dead peer detection disabled/,
    /proxy-ID p2 uses any \(0\.0\.0\.0\/0\) on the local side/,
  ]) assert.ok(hasF(lgF, 'info', re), 'missing info ' + re + ' in ' + lgF.join(' ; '));
  assert.strictEqual(lgF.filter(x => x.startsWith('warn|')).length, 10);

  // built-in default profiles, disabled, unzoned tunnel interface
  const df = tg('t-default');
  const dfSum = df.summary.map(ct).join(' | ');
  assert.ok(dfSum.includes('disabled') && dfSum.includes('zone: —'), dfSum);
  assert.ok(ct(setting(df, 'IKE crypto profile')).startsWith('default (built-in'));
  assert.strictEqual(ct(setting(df, 'Exchange mode')), 'auto');
  const dfF = findingsOf(df);
  assert.ok(hasF(dfF, 'warn', /uses the built-in default IKE crypto profile/));
  assert.ok(hasF(dfF, 'warn', /uses the built-in default IPsec crypto profile/));
  assert.ok(hasF(dfF, 'warn', /IKE profile default: encryption 3des is weak/));
  assert.ok(hasF(dfF, 'warn', /IPsec profile default: PFS group2 is weak/));
  assert.ok(hasF(dfF, 'warn', /tunnel interface tunnel\.3 is not in any zone/));
  assert.ok(hasF(dfF, 'info', /exchange-mode auto/));
  assert.ok(hasF(dfF, 'info', /tunnel is disabled/));
  assert.strictEqual(sec(df, 'access'), undefined, 'no zone -> no access rules section');

  // ---- GlobalProtect ----
  const gp = inv.sections[1];
  assert.strictEqual(gp.heading, 'GlobalProtect gateways');
  assert.strictEqual(gp.groupLabel, 'Gateway');
  assert.deepStrictEqual(gp.groups.map(g => g.title), ['gp-gw']);
  const gw = gp.groups[0];
  assert.deepStrictEqual(gw.sections.map(s => s.id), ['settings', 'client-configs', 'access', 'findings']);
  const gwSum = gw.summary.map(ct).join(' | ');
  for (const part of ['zone: gp-users', '2 client configs', 'pools: 384 addresses', 'split: Enabled (include), Disabled', '2 warnings']) {
    assert.ok(gwSum.includes(part), `gp summary has "${part}": ${gwSum}`);
  }
  const cc = sec(gw, 'client-configs').rows;
  assert.deepStrictEqual(cc.map(r => `${ct(r.cells.name)}|${ct(r.cells.users)}|${ct(r.cells.pools)}|${ct(r.cells.split)}`),
    ['staff|corp\\staff|10.50.0.0/24 (256)|Enabled (include)', 'everyone|any|10.50.0.128/25 (128)|Disabled']);
  assert.deepStrictEqual(sec(gw, 'access').ruleRows.map(r => r.aclName), ['gp-access']);
  const gwF = findingsOf(gw);
  assert.ok(hasF(gwF, 'warn', /client config everyone: source user any/));
  assert.ok(hasF(gwF, 'warn', /client config everyone: pool 10\.50\.0\.128\/25 overlaps 10\.50\.0\.0\/24 \(config staff\)/));
  assert.ok(hasF(gwF, 'info', /client config everyone: split tunneling Disabled \(full tunnel\)/));

  // ---- flat tables ----
  const ikeRows = inv.sections[2].rows;
  assert.deepStrictEqual(ikeRows.map(r => `${ct(r.cells.name)}|${ct(r.cells.usedBy)}|${ct(r.cells.status)}`),
    ['gw-hq|t-hq|enabled', 'gw-legacy|t-legacy|enabled', 'gw-default|t-default|enabled', 'gw-orphan|—|disabled']);
  const cp = inv.sections[3].rows.map(r => `${ct(r.cells.type)}|${ct(r.cells.name)}|${ct(r.cells.usedBy)}`);
  assert.deepStrictEqual(cp, [
    'IKE|strong-ike|gw-hq', 'IKE|weak-ike|gw-legacy', 'IKE|default (built-in)|gw-default',
    'IPsec|strong-ipsec|t-hq', 'IPsec|weak-ipsec|t-legacy', 'IPsec|default (built-in)|t-default',
  ]);
  const weakIkeRow = inv.sections[3].rows.find(r => ct(r.cells.name) === 'weak-ike');
  assert.strictEqual(tone(weakIkeRow.cells.issues), 'warn');
  assert.deepStrictEqual(inv.sections[4].rows.map(r => `${ct(r.cells.name)}|${ct(r.cells.auth)}|${ct(r.cells.gateways)}`),
    ['gp-portal|ldap-auth|gp.example.com']);

  // ---- aggregated findings ----
  const all = inv.sections[5].rows.map(r => `${ct(r.cells.level)}|${ct(r.cells.subject)}|${ct(r.cells.finding)}`);
  assert.ok(all.some(x => /^warn\|tunnel t-legacy\|IKE gateway gw-legacy: IKEv1 aggressive mode/.test(x)));
  assert.ok(all.some(x => /^warn\|GP gateway gp-gw\|client config everyone: source user any/.test(x)));
  assert.ok(all.some(x => /^warn\|IKE gateway gw-orphan\|IKE crypto profile missing-ike is not defined/.test(x)));
  assert.ok(all.some(x => /^info\|IKE gateway gw-orphan\|not used by any tunnel/.test(x)));
  const groupWarnTotal = s2s.groups.concat(gp.groups).reduce((n, g) => n + findingsOf(g).filter(x => x.startsWith('warn|')).length, 0);
  assert.strictEqual(all.filter(x => x.startsWith('warn|')).length, groupWarnTotal + 1, 'all group findings + orphan gateway');

  // rule-row ids unique across the inventory
  const ids = s2s.groups.concat(gp.groups).flatMap(g => g.sections.filter(s => s.ruleRows).flatMap(s => s.ruleRows.map(r => r.id)));
  assert.strictEqual(new Set(ids).size, ids.length);

  // XML export yields the same groups and findings
  const xinv = plain(pan.buildInventory(pan.parse(fixture('panos-vpn.xml')), {}));
  assert.deepStrictEqual(xinv.sections.map(s => s.id), inv.sections.map(s => s.id));
  assert.deepStrictEqual(xinv.sections[5].rows.map(r => r.cells), inv.sections[5].rows.map(r => r.cells));
  assert.deepStrictEqual(xinv.sections[0].groups.map(g => g.summary), s2s.groups.map(g => g.summary));

  // no VPN objects -> no tab
  assert.strictEqual(pan.buildInventory(pan.parse('set zone trust network layer3 [ ethernet1/2 ]\nset rulebase security rules r1 from trust\nset rulebase security rules r1 action allow\n'), {}), null);

  // no protocol version: the platform default (IKEv1) applies; an unused ikev2 subtree is ignored
  const nov = fixture('panos-vpn.set') + [
    'set network ike gateway gw-nov protocol ikev1 ike-crypto-profile strong-ike',
    'set network ike gateway gw-nov protocol ikev1 exchange-mode main',
    'set network ike gateway gw-nov protocol ikev2 ike-crypto-profile default',
    'set network ike gateway gw-nov authentication certificate local-certificate name fw-cert',
    'set network ike gateway gw-nov peer-address ip 192.0.2.77',
    'set network tunnel ipsec t-nov tunnel-interface tunnel.1',
    'set network tunnel ipsec t-nov auto-key ike-gateway gw-nov',
    'set network tunnel ipsec t-nov auto-key ipsec-crypto-profile strong-ipsec',
    '',
  ].join('\n');
  const ninv = plain(pan.buildInventory(pan.parse(nov), {}));
  const nt = ninv.sections[0].groups.find(g => g.title === 't-nov');
  const nf = findingsOf(nt);
  assert.ok(!nf.some(x => /built-in default IKE|IKE profile default/.test(x)), 'unused ikev2 default profile must not be evaluated: ' + nf.join(' ; '));
  assert.ok(hasF(nf, 'info', /IKE gateway gw-nov: IKEv1 in use/));
  assert.ok(nt.summary.map(ct).includes('IKEv1'));
  assert.strictEqual(ct(nt.sections[0].rows.find(r => ct(r.cells.name) === 'IKE version').cells.value), 'ikev1 (default)');

  // a tunnel zone with no explicit rules, and an undefined gateway / interface
  const extra = fixture('panos-vpn.set') + [
    'set zone vpn-quiet network layer3 [ tunnel.20 ]',
    'set network interface tunnel units tunnel.20',
    'set network tunnel ipsec t-quiet tunnel-interface tunnel.20',
    'set network tunnel ipsec t-quiet auto-key ike-gateway gw-hq',
    'set network tunnel ipsec t-quiet auto-key ipsec-crypto-profile strong-ipsec',
    'set network tunnel ipsec t-bad tunnel-interface tunnel.99',
    'set network tunnel ipsec t-bad auto-key ike-gateway gw-nope',
    'set network tunnel ipsec t-bad auto-key ipsec-crypto-profile ipsec-nope',
    '',
  ].join('\n');
  const einv = plain(pan.buildInventory(pan.parse(extra), {}));
  const eg = (t) => einv.sections[0].groups.find(g => g.title === t);
  assert.ok(hasF(findingsOf(eg('t-quiet')), 'info', /zone vpn-quiet has no explicit security rules/));
  assert.ok(hasF(findingsOf(eg('t-quiet')), 'info', /no proxy-IDs or routes over tunnel\.20/));
  const badF = findingsOf(eg('t-bad'));
  assert.ok(hasF(badF, 'warn', /IKE gateway gw-nope is not defined/));
  assert.ok(hasF(badF, 'warn', /IPsec crypto profile ipsec-nope is not defined/));
  assert.ok(hasF(badF, 'warn', /tunnel interface tunnel\.99 is not defined/));
};
