// Regression tests for the ASA bug scrub against Cisco's ASA 9.16-9.18 guides.
// Each block is tagged with the finding id (H = high, M = medium, L = low).
const assert = require('assert');
const { loadVendor, plain, loadPage } = require('./helpers');

const IFACES = `ASA Version 9.16(1)
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.0.0
`;

module.exports = async () => {
  // Each finding is checked independently and failures are collected, so one
  // run reports every regression (and every finding can be seen failing on its own).
  const failures = [];
  const check = async (id, fn) => { try { await fn(); } catch (e) { failures.push(`${id}: ${e.message.split('\n')[0]}`); } };
  const asa = loadVendor('fwrra-asa.html', 'asa');
  const rows = (cfg) => asa.buildRuleset(asa.parse(cfg), {}).filter(r => r.type === 'rule');
  const rule = (rs, frag) => {
    const r = rs.find(x => !x.implicit && x.entry.raw && x.entry.raw.includes(frag));
    assert.ok(r, 'expected a rule containing: ' + frag);
    return plain(r);
  };
  // Array.from: rows come from the engine's vm realm (a different Array prototype)
  const implicitPairs = (rs) => Array.from(rs).filter(r => r.implicit).map(r => r.interface).sort();
  const svc = (r) => r.scored.services.map(c => `${c.protocol}/${c.destPort == null ? '*' : c.destPort}${c.isRange ? '-' + c.destPortEnd : ''}`).sort();
  const tagLabels = (r) => (r.tags || []).map(t => t.label);

  // ---- H1: the auto-NAT `object network` block must not wipe the object ----
  await check('H1', async () => {
    const cfg = IFACES + `object network BIG-NET
 subnet 10.0.0.0 255.255.0.0
access-list OUT extended permit tcp any object BIG-NET eq ssh
access-group OUT in interface outside
object network BIG-NET
 nat (inside,outside) dynamic interface
`;
    const r = rule(rows(cfg), 'object BIG-NET');
    assert.strictEqual(r.scored.dstResolved.kind, 'subnet', 'H1: object keeps its subnet after the NAT block');
    assert.strictEqual(r.scored.dstResolved.prefixLen, 16);
    assert.strictEqual(r.scored.dstResolved.name, 'BIG-NET');
  });

  // ---- H2: `access-group NAME global` rules are scored; no implicit permits remain ----
  await check('H2', async () => {
    const cfg = IFACES + `access-list GLOBAL_ACL extended permit tcp any any eq telnet
access-group GLOBAL_ACL global
`;
    const parsed = plain(asa.parse(cfg));
    assert.ok(parsed.accessGroups.some(g => g.aclName === 'GLOBAL_ACL' && g.global === true), 'H2: global access-group parsed');
    const rs = rows(cfg);
    const g = rule(rs, 'eq telnet');
    assert.strictEqual(g.aclName, 'GLOBAL_ACL');
    assert.strictEqual(g.interface, 'global');
    assert.deepStrictEqual(g.fromZones, ['any'], 'H2: a global rule applies inbound on every interface');
    assert.deepStrictEqual(implicitPairs(rs), [], 'H2: a global ACL removes the higher-to-lower implicit permit');
  });

  // ---- H3: management-only interfaces never pass through traffic ----
  await check('H3', async () => {
    const cfg = IFACES + `interface Management0/0
 management-only
 nameif management
 security-level 100
`;
    assert.deepStrictEqual(implicitPairs(rows(cfg)), ['inside → outside'], 'H3: no implicit rows involve the management interface');
  });

  // ---- H4: port ranges score on the worst port inside; a full range is any port ----
  await check('H4', async () => {
    const cfg = IFACES + `access-list IN extended permit tcp host 10.0.0.1 host 10.0.0.2 range 1024 65535
access-list IN extended permit tcp host 10.0.0.1 host 10.0.0.3 eq 3389
access-list IN extended permit tcp host 10.0.0.1 host 10.0.0.4 range 1 65535
access-group IN in interface inside
`;
    const rs = rows(cfg);
    const wide = rule(rs, 'range 1024 65535');
    const rdp = rule(rs, 'eq 3389');
    assert.ok(wide.scored.service.score >= rdp.scored.service.score, `H4: 1024-65535 contains RDP (${wide.scored.service.score} vs ${rdp.scored.service.score})`);
    assert.ok(wide.scored.score >= rdp.scored.score, 'H4: the wide range never scores below RDP alone');
    const full = rule(rs, 'range 1 65535');
    assert.deepStrictEqual(svc(full), ['tcp/*'], 'H4: range 1-65535 is any port');
    assert.strictEqual(full.scored.service.name, 'tcp (any port)');
  });

  // ---- H5: ASA logs denied packets by default (syslog 106023); only `log disable` is silent ----
  await check('H5', async () => {
    const cfg = IFACES + `access-list OUT extended deny ip any host 10.0.0.9
access-list OUT extended deny ip any host 10.0.0.10 log default
access-list OUT extended deny ip any host 10.0.0.11 log disable
access-list OUT extended permit tcp any host 10.0.0.12 eq www
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    const plainDeny = rule(rs, 'host 10.0.0.9');
    assert.strictEqual(plainDeny.scored.logging.flagged, false, 'H5: deny without `log` is logged by default');
    assert.ok(/106023/.test(plainDeny.scored.logging.label + plainDeny.scored.logging.detail));
    assert.strictEqual(rule(rs, 'log default').scored.logging.flagged, false, 'H5: `log default` = default deny logging');
    const silent = rule(rs, 'log disable');
    assert.strictEqual(silent.scored.logging.flagged, true);
    assert.strictEqual(silent.scored.logging.severity, 'high', 'H5: a silenced deny stays high severity');
    const permit = rule(rs, 'host 10.0.0.12');
    assert.strictEqual(permit.scored.logging.flagged, true, 'H5: permits without `log` still produce no per-hit message');
    assert.strictEqual(permit.scored.logging.severity, 'medium');
  });

  // ---- M1: an icmp-type object-group in the ICMP argument is ICMP, not "IP any" ----
  await check('M1', async () => {
    const cfg = IFACES + `object-group icmp-type ICMP-OK
 icmp-object echo
 icmp-object echo-reply
access-list OUT extended permit icmp any any object-group ICMP-OK
access-group OUT in interface outside
`;
    const r = rule(rows(cfg), 'object-group ICMP-OK');
    assert.deepStrictEqual(svc(r), ['icmp/*'], 'M1: resolves to icmp');
    assert.strictEqual(r.scored.service.name, 'ICMP');
  });

  // ---- M2: control-plane ACLs (to-the-box) don't suppress implicit permits ----
  await check('M2', async () => {
    const cfg = IFACES + `interface GigabitEthernet0/2
 nameif dmz
 security-level 50
access-list CP_ACL extended deny udp any any eq isakmp
access-group CP_ACL in interface dmz control-plane
`;
    const parsed = plain(asa.parse(cfg));
    assert.ok(parsed.accessGroups.some(g => g.aclName === 'CP_ACL' && g.controlPlane === true), 'M2: control-plane flag parsed');
    const rs = rows(cfg);
    assert.ok(implicitPairs(rs).includes('dmz → outside'), 'M2: dmz keeps its implicit permit for through traffic');
    assert.ok(tagLabels(rule(rs, 'eq isakmp')).includes('CONTROL-PLANE'), 'M2: control-plane rows are tagged');
  });

  // ---- M3: same-security-traffic permit inter-interface creates implicit permits between equal levels ----
  await check('M3', async () => {
    const two = IFACES + `interface GigabitEthernet0/2
 nameif dmz
 security-level 50
interface GigabitEthernet0/3
 nameif dmz2
 security-level 50
`;
    assert.ok(!implicitPairs(rows(two)).includes('dmz → dmz2'), 'M3: equal levels are blocked by default');
    const withSame = implicitPairs(rows(two + 'same-security-traffic permit inter-interface\n'));
    assert.ok(withSame.includes('dmz → dmz2') && withSame.includes('dmz2 → dmz'), 'M3: both directions implicitly permitted');
  });

  // ---- M4: `interface <nameif>` as an address ----
  await check('M4', async () => {
    const cfg = IFACES + `access-list OUT extended permit tcp any interface outside eq https
access-group OUT in interface outside
`;
    const r = rule(rows(cfg), 'interface outside');
    assert.strictEqual(r.scored.dstResolved.kind, 'host', 'M4: the interface is a single address');
    assert.strictEqual(r.scored.dstResolved.address, '203.0.113.2');
    assert.strictEqual(r.scored.dstResolved.name, 'interface outside');
    assert.deepStrictEqual(svc(r), ['tcp/443'], 'M4: the port is not lost');
  });

  // ---- M5: identity-firewall and TrustSec arguments don't shift the addresses ----
  await check('M5', async () => {
    const cfg = IFACES + `access-list OUT extended permit ip user LOCAL\\idfw any 10.0.0.0 255.255.255.0
access-list OUT extended permit ip security-group name sg-eng any security-group tag 7 host 10.0.0.20
access-list OUT extended permit ip object-group-user ENG_USERS any host 10.0.0.21
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    const u = rule(rs, 'user LOCAL');
    assert.strictEqual(u.scored.srcResolved.kind, 'any', 'M5: source is any');
    assert.strictEqual(u.scored.dstResolved.kind, 'subnet');
    assert.strictEqual(u.scored.dstResolved.prefixLen, 24);
    assert.ok(tagLabels(u).includes('USER'));
    const s = rule(rs, 'security-group name');
    assert.strictEqual(s.scored.srcResolved.kind, 'any');
    assert.strictEqual(s.scored.dstResolved.kind, 'host');
    assert.strictEqual(s.scored.dstResolved.address, '10.0.0.20');
    assert.ok(tagLabels(s).includes('SGT'));
    const g = rule(rs, 'object-group-user');
    assert.strictEqual(g.scored.dstResolved.address, '10.0.0.21');
  });

  // ---- M6: IPv6 prefixes in ACEs, network objects and group members ----
  await check('M6', async () => {
    const cfg = IFACES + `object network V6-NET
 subnet 2001:db8:10::/48
object network V6-LAN
 subnet 2001:db8:1:1::/64
object network V4-LAN
 subnet 10.1.1.0 255.255.255.0
object-group network V6-GRP
 network-object 2001:db8:20::/48
 network-object host 10.0.9.9
access-list OUT extended permit ip 2001:db8:30::/48 host 10.0.0.30
access-list OUT extended permit tcp any6 object V6-LAN eq ssh
access-list OUT extended permit tcp any4 object V4-LAN eq ssh
access-list OUT extended permit tcp any object-group V6-GRP eq https
access-list OUT extended permit tcp any object V6-NET eq https
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    const p = rule(rs, '2001:db8:30::/48');
    assert.strictEqual(p.scored.srcResolved.kind, 'subnet');
    assert.strictEqual(p.scored.srcResolved.ipv6, true);
    assert.strictEqual(p.scored.srcResolved.prefixLen, 48);
    assert.ok(p.scored.srcScope.breadth > 40, 'M6: a /48 is a broad site prefix, not one address');
    const v6lan = rule(rs, 'object V6-LAN');
    const v4lan = rule(rs, 'object V4-LAN');
    assert.strictEqual(v6lan.scored.dstScope.breadth, v4lan.scored.dstScope.breadth, 'M6: an IPv6 /64 LAN scores like an IPv4 /24');
    assert.strictEqual(v6lan.scored.score, v4lan.scored.score);
    const grp = rule(rs, 'object-group V6-GRP');
    assert.strictEqual(grp.scored.dstResolved.members.length, 2, 'M6: IPv6 network-object member kept');
    assert.strictEqual(rule(rs, 'object V6-NET').scored.dstResolved.kind, 'subnet', 'M6: IPv6 subnet object resolves');
  });

  // ---- M7: address ranges count their real size (shared engine) ----
  await check('M7', async () => {
    const cfg = IFACES + `object network DHCP-RANGE
 range 10.0.5.1 10.0.5.254
access-list OUT extended permit tcp host 10.9.9.9 object DHCP-RANGE eq https
access-group OUT in interface outside
`;
    const r = rule(rows(cfg), 'DHCP-RANGE');
    assert.ok(r.scored.dstScope.breadth > 24, `M7: 254 addresses (breadth ${r.scored.dstScope.breadth})`);
  });

  // ---- M8: an extended split-tunnel ACL lists its SOURCE networks ----
  await check('M8', async () => {
    const cfg = `ASA Version 9.16(1)
interface GigabitEthernet0/0
 nameif outside
 security-level 0
ip local pool POOL1 10.60.0.10-10.60.0.50 mask 255.255.255.0
access-list SPLIT_EXT extended permit ip 10.50.0.0 255.255.0.0 any4
group-policy GP1 internal
group-policy GP1 attributes
 split-tunnel-policy tunnelspecified
 split-tunnel-network-list value SPLIT_EXT
tunnel-group TG1 type remote-access
tunnel-group TG1 general-attributes
 address-pool POOL1
 default-group-policy GP1
`;
    const inv = plain(asa.buildInventory(asa.parse(cfg), {}));
    const tg = inv.sections.find(s => s.id === 'tunnel-groups').rows[0];
    const nets = tg.detail.find(b => b.kind === 'networks').entries.map(e => e.resolved);
    assert.deepStrictEqual(nets.map(n => `${n.kind}:${n.address}/${n.prefixLen}`), ['subnet:10.50.0.0/16'], 'M8: tunneled network is the source');
  });

  // ---- M9: an object reached by two paths is not a fake cyclic host ----
  await check('M9', async () => {
    const cfg = IFACES + `object network NET16
 subnet 10.9.0.0 255.255.0.0
object-group network LEAF
 network-object object NET16
object-group network DIAMOND
 group-object LEAF
 network-object object NET16
 network-object host 10.0.0.77
object-group network FLAT
 network-object object NET16
 network-object host 10.0.0.77
access-list OUT extended permit tcp any object-group DIAMOND eq https
access-list OUT extended permit tcp any object-group FLAT eq https
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    const d = rule(rs, 'DIAMOND');
    const second = d.scored.dstResolved.members[1];
    assert.strictEqual(second.kind, 'subnet', 'M9: second path resolves to the real object');
    assert.ok(!second.cyclic);
    assert.strictEqual(d.scored.dstScope.breadth, rule(rs, 'object-group FLAT').scored.dstScope.breadth, 'M9: duplicates are not double-counted');
  });

  // ---- M10: legacy `name` aliases resolve ----
  await check('M10', async () => {
    const cfg = `ASA Version 9.16(1)
names
name 10.20.0.0 LEGACY-NET description legacy alias
name 10.20.1.5 LEGACY-HOST
` + IFACES.replace('ASA Version 9.16(1)\n', '') + `object-group network ALIAS-GRP
 network-object LEGACY-NET 255.255.0.0
 network-object host LEGACY-HOST
access-list OUT extended permit tcp any LEGACY-NET 255.255.0.0 eq ssh
access-list OUT extended permit tcp any host LEGACY-HOST eq ssh
access-list OUT extended permit tcp any object-group ALIAS-GRP eq https
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    const net = rule(rs, 'LEGACY-NET 255.255.0.0');
    assert.strictEqual(net.scored.dstResolved.kind, 'subnet');
    assert.strictEqual(net.scored.dstResolved.address, '10.20.0.0');
    assert.strictEqual(net.scored.dstResolved.prefixLen, 16);
    assert.strictEqual(net.scored.dstResolved.name, 'LEGACY-NET');
    assert.deepStrictEqual(svc(net), ['tcp/22'], 'M10: the port is not lost');
    const host = rule(rs, 'host LEGACY-HOST');
    assert.strictEqual(host.scored.dstResolved.address, '10.20.1.5');
    assert.strictEqual(host.scored.dstResolved.name, 'LEGACY-HOST');
    const grp = rule(rs, 'ALIAS-GRP').scored.dstResolved.members;
    assert.deepStrictEqual(grp.map(m => m.address), ['10.20.0.0', '10.20.1.5']);
  });

  // ---- L1: a service object-group in the SOURCE port position ----
  await check('L1', async () => {
    const cfg = IFACES + `object-group service SRC-PORTS tcp
 port-object eq 53
access-list OUT extended permit tcp any object-group SRC-PORTS any
access-group OUT in interface outside
`;
    const r = rule(rows(cfg), 'SRC-PORTS');
    assert.strictEqual(r.scored.dstResolved.kind, 'any', 'L1: destination stays any');
    assert.deepStrictEqual(svc(r), ['tcp/*']);
  });

  // ---- L2: kerberos is port 750 in Cisco's literal table ----
  await check('L2', async () => {
    const cfg = IFACES + `access-list OUT extended permit tcp any host 10.0.0.7 eq kerberos
access-group OUT in interface outside
`;
    assert.deepStrictEqual(svc(rule(rows(cfg), 'kerberos')), ['tcp/750']);
  });

  // ---- L3: protocol literals and numbers ----
  await check('L3', async () => {
    const cfg = IFACES + `access-list OUT extended permit icmp6 any host 10.0.0.40
access-list OUT extended permit icmp any host 10.0.0.41
access-list OUT extended permit pptp any host 10.0.0.42
access-list OUT extended permit 47 any host 10.0.0.43
access-list OUT extended permit gre any host 10.0.0.44
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    assert.strictEqual(rule(rs, 'icmp6').scored.service.score, rule(rs, 'host 10.0.0.41').scored.service.score, 'L3: icmp6 scores like icmp');
    const gre = rule(rs, 'host 10.0.0.44');
    for (const frag of ['pptp', 'permit 47']) {
      const r = rule(rs, frag);
      assert.deepStrictEqual(svc(r), ['gre/*'], `L3: ${frag} is GRE`);
      assert.strictEqual(r.scored.service.score, gre.scored.service.score);
    }
  });

  // ---- L4: ICMP has no ports, so no "any port" exposure bump ----
  await check('L4', async () => {
    const cfg = IFACES + `access-list OUT extended permit icmp any host 10.0.0.5 echo
access-list OUT extended permit tcp any host 10.0.0.5 eq https
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    assert.strictEqual(rule(rs, 'echo').scored.exposure.score, rule(rs, 'eq https').scored.exposure.score, 'L4: same endpoints, same exposure');
  });

  // ---- L5: rule numbers match `show access-list` (remarks are numbered) ----
  await check('L5', async () => {
    const cfg = IFACES + `access-list OUT remark allow web
access-list OUT extended permit tcp any host 10.0.0.5 eq https
access-list OUT remark allow mail
access-list OUT extended permit tcp any host 10.0.0.6 eq smtp
access-group OUT in interface outside
`;
    const rs = rows(cfg);
    assert.strictEqual(rule(rs, 'eq https').ruleNumber, 2);
    assert.strictEqual(rule(rs, 'eq smtp').ruleNumber, 4);
  });

  // ---- L6: `access-list NAME line N extended ...` is parsed ----
  await check('L6', async () => {
    const cfg = IFACES + `access-list OUT extended permit tcp any host 10.0.0.5 eq https
access-list OUT line 1 extended permit tcp any host 10.0.0.6 eq smtp
access-list OUT line 1 remark inserted remark
access-group OUT in interface outside
`;
    rule(rows(cfg), 'eq smtp');
  });

  // ---- L7: shutdown interfaces pass no traffic ----
  await check('L7', async () => {
    const cfg = IFACES + `interface GigabitEthernet0/4
 shutdown
 nameif spare
 security-level 40
`;
    assert.deepStrictEqual(implicitPairs(rows(cfg)), ['inside → outside'], 'L7: nothing to or from a shut interface');
  });

  // ---- L8: an interface named inside with no security-level line defaults to 100 ----
  await check('L8', async () => {
    const cfg = `ASA Version 9.16(1)
interface GigabitEthernet0/0
 nameif outside
interface GigabitEthernet0/1
 nameif inside
`;
    const c = plain(asa.parse(cfg));
    assert.strictEqual(c.interfaces.inside.securityLevel, 100);
    assert.strictEqual(c.interfaces.outside.securityLevel, 0);
    assert.deepStrictEqual(implicitPairs(rows(cfg)), ['inside → outside']);
  });

  // ---- L9: time-range ACEs are tagged ----
  await check('L9', async () => {
    const cfg = IFACES + `access-list OUT extended permit tcp any host 10.0.0.8 eq www time-range WORK_HOURS
access-group OUT in interface outside
`;
    const r = rule(rows(cfg), 'time-range');
    const t = (r.tags || []).find(x => x.label === 'TIME-RANGE');
    assert.ok(t && /WORK_HOURS/.test(t.title), 'L9: tagged with the time-range name');
    // the tag renders in the rule table
    const { d } = await loadPage('fwrra-asa.html', cfg);
    const tr = [...d.querySelectorAll('#ruleTableBody tr.rule-row')].find(x => x.textContent.includes('10.0.0.8'));
    assert.ok(tr && tr.textContent.includes('TIME-RANGE'), 'L9: tag visible in the table');
  });

  // ---- L10: undefined references err high (assume any), not one address ----
  await check('L10', async () => {
    const cfg = IFACES + `access-list OUT extended permit tcp host 10.9.9.9 object NOPE eq ssh
access-group OUT in interface outside
`;
    const r = rule(rows(cfg), 'object NOPE');
    assert.strictEqual(r.scored.dstResolved.unresolved, true);
    assert.strictEqual(r.scored.dstScope.breadth, 100, 'L10: an unresolved reference is treated as any');
  });
  if (failures.length) throw new Error(`${failures.length} finding(s) regressed:\n  ` + failures.join('\n  '));
};
