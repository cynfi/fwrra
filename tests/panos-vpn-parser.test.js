const assert = require('assert');
const { loadVendor, fixture, plain, domParserGlobals } = require('./helpers');

module.exports = async () => {
  const pan = loadVendor('fwrra-panos.html', 'panos', domParserGlobals());
  const setCfg = plain(pan.parse(fixture('panos-vpn.set')));
  const xmlCfg = plain(pan.parse(fixture('panos-vpn.xml')));
  const v = setCfg.vpn;
  assert.ok(v, 'config.vpn present');

  // set and XML exports produce an identical VPN model
  assert.deepStrictEqual(xmlCfg.vpn, v);

  // secrets are never read or stored
  for (const c of [setCfg, xmlCfg]) {
    const s = JSON.stringify(c);
    assert.ok(!s.includes('SECRETHASH'), 'pre-shared key value must not be stored');
  }

  // crypto profiles
  assert.deepStrictEqual(v.ikeCryptoProfiles['weak-ike'],
    { name: 'weak-ike', encryption: ['3des'], hash: ['sha1'], dhGroup: ['group2'], lifetime: { value: 48, unit: 'hours' } });
  assert.deepStrictEqual(v.ipsecCryptoProfiles['strong-ipsec'],
    { name: 'strong-ipsec', espEncryption: ['aes-256-gcm'], espAuthentication: ['none'], dhGroup: 'group20', lifetime: { value: 1, unit: 'hours' }, protocol: 'esp' });
  assert.strictEqual(v.ipsecCryptoProfiles['weak-ipsec'].dhGroup, 'no-pfs');

  // IKE gateways
  assert.deepStrictEqual(v.ikeGateways['gw-hq'], {
    name: 'gw-hq', version: 'ikev2', exchangeMode: null,
    ikeCryptoProfile: { ikev1: null, ikev2: 'strong-ike' },
    authType: 'certificate', peer: { kind: 'ip', value: '198.51.100.10' },
    local: { interface: 'ethernet1/1', ip: null },
    natTraversal: true, passiveMode: false, dpd: true, disabled: false,
  });
  const leg = v.ikeGateways['gw-legacy'];
  assert.strictEqual(leg.exchangeMode, 'aggressive');
  assert.strictEqual(leg.authType, 'pre-shared-key');
  assert.deepStrictEqual(leg.peer, { kind: 'dynamic', value: null });
  assert.strictEqual(leg.dpd, false);
  assert.deepStrictEqual(v.ikeGateways['gw-default'].peer, { kind: 'fqdn', value: 'branch.example.net' });
  assert.strictEqual(v.ikeGateways['gw-default'].dpd, null);
  assert.strictEqual(v.ikeGateways['gw-orphan'].disabled, true);

  // IPsec tunnels
  assert.deepStrictEqual(v.ipsecTunnels['t-legacy'], {
    name: 't-legacy', tunnelInterface: 'tunnel.2', ikeGateways: ['gw-legacy'], ipsecCryptoProfile: 'weak-ipsec',
    proxyIds: [
      { name: 'p1', local: '10.0.0.0/24', remote: '192.168.50.0/24', protocol: 'any' },
      { name: 'p2', local: '0.0.0.0/0', remote: '192.168.51.0/24', protocol: 'any' },
    ],
    disabled: false,
  });
  assert.strictEqual(v.ipsecTunnels['t-default'].disabled, true);
  assert.deepStrictEqual(v.ipsecTunnels['t-hq'].proxyIds, []);

  // tunnel interfaces + zones; routes incl. logical-router
  assert.deepStrictEqual(v.tunnelInterfaces['tunnel.1'], { name: 'tunnel.1', ip: '10.255.1.1/30', zone: 'vpn-hq' });
  assert.deepStrictEqual(v.tunnelInterfaces['tunnel.3'], { name: 'tunnel.3', ip: null, zone: null });
  assert.deepStrictEqual(v.tunnelRoutes, [
    { name: 'to-hq', dest: '172.16.0.0/16', iface: 'tunnel.1' },
    { name: 'to-hq2', dest: '172.17.0.0/16', iface: 'tunnel.1' },
  ]);

  // GlobalProtect
  assert.deepStrictEqual(v.gpGateways['gp-gw'], {
    name: 'gp-gw', tunnelInterface: 'tunnel.10', local: { interface: 'ethernet1/1', ip: null }, authProfiles: ['ldap-auth'],
    configs: [
      { name: 'staff', sourceUsers: ['corp\\staff'], os: ['any'], ipPools: ['10.50.0.0/24'], accessRoutes: ['10.0.0.0/8'], excludeRoutes: [] },
      { name: 'everyone', sourceUsers: ['any'], os: [], ipPools: ['10.50.0.128/25'], accessRoutes: [], excludeRoutes: [] },
    ],
  });
  assert.deepStrictEqual(v.gpPortals['gp-portal'], { name: 'gp-portal', authProfiles: ['ldap-auth'], gateways: ['gp.example.com'] });

  // existing (non-VPN) parse is unaffected: tunnel units are not layer3 interfaces, rules intact
  assert.strictEqual(setCfg.rules.length, 5);
  assert.strictEqual(setCfg.interfaces['ethernet1/1'].isDefaultRouteEgress, true);
  assert.strictEqual(xmlCfg.rules.length, 5);

  // CRLF input parses identically
  assert.deepStrictEqual(plain(pan.parse(fixture('panos-vpn.set').replace(/\n/g, '\r\n'))).vpn, v);

  // a PAN config without VPN -> empty collections
  const plainCfg = plain(pan.parse('set zone trust network layer3 [ ethernet1/2 ]\nset rulebase security rules r1 from trust\nset rulebase security rules r1 action allow\n'));
  assert.deepStrictEqual(plainCfg.vpn.ipsecTunnels, {});
  assert.deepStrictEqual(plainCfg.vpn.gpGateways, {});
  assert.deepStrictEqual(plainCfg.vpn.tunnelRoutes, []);
};
