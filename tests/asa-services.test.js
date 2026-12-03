const assert = require('assert');
const { loadVendor, plain } = require('./helpers');

const CFG = `ASA Version 9.16(1)
interface GigabitEthernet0/0
 nameif outside
 security-level 0
object service OBJ-RDP
 service tcp destination eq 3389
object service OBJ-RANGE
 service udp destination range 5000 5010
object-group service MODERN
 description modern-style service group
 service-object tcp destination eq ssh
 service-object tcp destination range 8000 8080
 service-object tcp-udp destination eq domain
 service-object udp destination eq 161
 service-object icmp echo
 service-object object OBJ-RDP
object-group service LEGACY tcp
 port-object eq https
 port-object range 1024 1030
object-group service LEGACY_UDP udp
 port-object eq 514
object-group service NESTED
 group-object MODERN
 service-object tcp destination eq 445
object-group service SRCPORT
 service-object tcp source eq 1234 destination eq telnet
object-group service SRCONLY
 service-object tcp source eq 1234
object-group service CMP
 service-object tcp destination gt 1023
access-list A1 extended permit object-group MODERN any host 10.0.0.1
access-list A1 extended permit tcp any host 10.0.0.2 object-group LEGACY
access-list A1 extended permit udp any host 10.0.0.3 object-group LEGACY_UDP
access-list A1 extended permit object-group NESTED any host 10.0.0.4
access-list A1 extended permit object-group SRCPORT any host 10.0.0.5
access-list A1 extended permit tcp any host 10.0.0.6 eq www
access-list A1 extended permit object OBJ-RDP any host 10.0.0.7
access-list A1 extended permit tcp any host 10.0.0.8 eq ssh
access-list A1 extended permit tcp any host 10.0.0.9 eq telnet
access-list A1 extended permit tcp-udp any host 10.0.0.10 eq domain
access-list A1 extended permit object-group SRCONLY any host 10.0.0.11
access-list A1 extended permit object-group CMP any host 10.0.0.12
access-list A1 extended permit tcp any host 10.0.0.13 range ftp-data ftp
access-list A1 extended permit tcp any host 10.0.0.14 object OBJ-RDP
access-list A1 extended permit object OBJ-RANGE any host 10.0.0.15
access-list A1 extended deny object-group MODERN any host 10.0.0.16
access-group A1 in interface outside
`;

// "tcp/22", "tcp/8000-8080", "icmp/*", "tcp/*" (any port)
const key = (c) => `${c.protocol}/${c.destPort == null ? '*' : c.destPort}${c.isRange ? '-' + c.destPortEnd : ''}`;

module.exports = async () => {
  const asa = loadVendor('fwrra-asa.html', 'asa');
  const rows = asa.buildRuleset(asa.parse(CFG), {}).filter(r => r.type === 'rule' && !r.implicit);
  const byHost = (h) => {
    const r = rows.find(x => x.entry.raw.includes(`host ${h} `) || x.entry.raw.endsWith(`host ${h}`));
    assert.ok(r, 'rule for ' + h);
    return plain(r.scored);
  };
  const svc = (h) => byHost(h).services.map(key).sort();

  // 1. service object-group in the protocol position keeps its ports
  assert.deepStrictEqual(svc('10.0.0.1'),
    ['icmp/*', 'tcp/22', 'tcp/3389', 'tcp/53', 'tcp/8000-8080', 'udp/161', 'udp/53']);
  const modern = byHost('10.0.0.1');
  assert.notStrictEqual(modern.service.name, 'tcp (any port)');
  assert.strictEqual(modern.service.score, 50, 'worst member is SSH/RDP (50), not "any port" (65)');

  // legacy typed groups (port-object), incl. ranges
  assert.deepStrictEqual(svc('10.0.0.2'), ['tcp/1024-1030', 'tcp/443']);
  assert.deepStrictEqual(svc('10.0.0.3'), ['udp/514']);

  // nested groups
  assert.ok(svc('10.0.0.4').includes('tcp/445') && svc('10.0.0.4').includes('tcp/22'));
  assert.strictEqual(byHost('10.0.0.4').service.name, 'SMB');

  // source port is not the destination port; port names translated
  assert.deepStrictEqual(svc('10.0.0.5'), ['tcp/23']);
  assert.strictEqual(byHost('10.0.0.5').service.name, 'Telnet');

  // 2. ASA port names map to numbers on plain ACL lines too
  assert.deepStrictEqual(svc('10.0.0.6'), ['tcp/80']);
  assert.strictEqual(byHost('10.0.0.8').service.name, 'SSH');
  assert.strictEqual(byHost('10.0.0.8').service.score, 50);
  assert.strictEqual(byHost('10.0.0.9').service.name, 'Telnet');
  assert.strictEqual(byHost('10.0.0.9').service.score, 60);

  // service object in the protocol position and in the destination position
  assert.deepStrictEqual(svc('10.0.0.7'), ['tcp/3389']);
  assert.strictEqual(byHost('10.0.0.7').service.name, 'RDP');
  assert.deepStrictEqual(svc('10.0.0.14'), ['tcp/3389']);
  assert.deepStrictEqual(svc('10.0.0.15'), ['udp/5000-5010']);

  // 4. tcp-udp expands to both protocols
  assert.deepStrictEqual(svc('10.0.0.10'), ['tcp/53', 'udp/53']);

  // source-only / comparison operators = any destination port (conservative)
  assert.deepStrictEqual(svc('10.0.0.11'), ['tcp/*']);
  assert.deepStrictEqual(svc('10.0.0.12'), ['tcp/*']);

  // named range on an ACL line
  assert.deepStrictEqual(svc('10.0.0.13'), ['tcp/20-21']);

  // deny rules resolve services the same way (display/export)
  assert.deepStrictEqual(svc('10.0.0.16'),
    ['icmp/*', 'tcp/22', 'tcp/3389', 'tcp/53', 'tcp/8000-8080', 'udp/161', 'udp/53']);

  // 3. parser keeps every member (nothing silently dropped)
  const groups = plain(asa.parse(CFG).groups);
  assert.strictEqual(groups.MODERN.members.length, 6);
  assert.strictEqual(groups.LEGACY.members.length, 2);
};
