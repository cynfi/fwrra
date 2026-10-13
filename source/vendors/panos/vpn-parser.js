// ============================================================
// PAN-OS VPN grammar: site-to-site IPsec + GlobalProtect
// ============================================================
// Fills `config.vpn` from either the `set` format or the XML export, with an
// identical shape for both (see docs/superpowers/specs/2026-10-13-panos-vpn-design.md):
//   IKE/IPsec crypto profiles, IKE gateways, IPsec tunnels (+ proxy-IDs),
//   tunnel interfaces (+ zone), static routes over tunnel interfaces (both
//   virtual-router and the 10.2+ logical-router), GlobalProtect gateways and
//   portals.
// Secrets are never read: for authentication only the METHOD (pre-shared-key
// vs certificate) is recorded, never a key value or certificate body.
// Keywords are located anywhere in a `set` line, so vsys / template prefixes
// are tolerated. Unknown elements are ignored.

function panVpnEmpty() {
  return {
    ikeCryptoProfiles: {}, ipsecCryptoProfiles: {}, ikeGateways: {}, ipsecTunnels: {},
    tunnelInterfaces: {}, tunnelRoutes: [], gpGateways: {}, gpPortals: {},
  };
}

function panVpnIkeProfile(v, name) {
  return v.ikeCryptoProfiles[name] || (v.ikeCryptoProfiles[name] =
    { name, encryption: [], hash: [], dhGroup: [], lifetime: null });
}
function panVpnIpsecProfile(v, name) {
  return v.ipsecCryptoProfiles[name] || (v.ipsecCryptoProfiles[name] =
    { name, espEncryption: [], espAuthentication: [], dhGroup: null, lifetime: null, protocol: 'esp' });
}
function panVpnGateway(v, name) {
  return v.ikeGateways[name] || (v.ikeGateways[name] = {
    name, version: null, exchangeMode: null, ikeCryptoProfile: { ikev1: null, ikev2: null },
    authType: null, peer: { kind: 'ip', value: null }, local: { interface: null, ip: null },
    natTraversal: false, passiveMode: false, dpd: null, disabled: false,
  });
}
function panVpnTunnel(v, name) {
  return v.ipsecTunnels[name] || (v.ipsecTunnels[name] =
    { name, tunnelInterface: null, ikeGateways: [], ipsecCryptoProfile: null, proxyIds: [], disabled: false });
}
function panVpnTunnelIf(v, name) {
  return v.tunnelInterfaces[name] || (v.tunnelInterfaces[name] = { name, ip: null, zone: null });
}
function panVpnGp(v, name) {
  return v.gpGateways[name] || (v.gpGateways[name] =
    { name, tunnelInterface: null, local: { interface: null, ip: null }, authProfiles: [], configs: [] });
}
function panVpnGpConfig(gw, name) {
  let c = gw.configs.find(x => x.name === name);
  if (!c) {
    c = { name, sourceUsers: [], os: [], ipPools: [], accessRoutes: [], excludeRoutes: [] };
    gw.configs.push(c);
  }
  return c;
}
function panVpnPortal(v, name) {
  return v.gpPortals[name] || (v.gpPortals[name] = { name, authProfiles: [], gateways: [] });
}
function panVpnProxy(t, name) {
  let p = t.proxyIds.find(x => x.name === name);
  if (!p) { p = { name, local: null, remote: null, protocol: 'any' }; t.proxyIds.push(p); }
  return p;
}
function panVpnPushUnique(arr, val) { if (val && !arr.includes(val)) arr.push(val); }

// Shared tail for both formats: zone membership of tunnel interfaces, and the
// static routes that point at a tunnel interface (virtual-router routes come
// from the main parser's config.routes; logical-router routes are passed in).
function panVpnFinish(v, config, logicalRoutes) {
  for (const zName of Object.keys(config.zones || {})) {
    for (const intf of config.zones[zName].interfaces || []) {
      if (/^tunnel(\.|$)/.test(intf)) panVpnTunnelIf(v, intf).zone = zName;
    }
  }
  const routes = (config.routes || []).concat(logicalRoutes);
  v.tunnelRoutes = routes
    .filter(r => r.iface && /^tunnel(\.|$)/.test(r.iface))
    .map(r => ({ name: r._name || null, dest: r.dest || null, iface: r.iface }));
  return v;
}

// ---------------- `set` format ----------------
function parsePanOSVpnSet(lines, config) {
  const v = panVpnEmpty();
  const logicalRoutes = [];
  const lrByName = new Map();

  for (const raw of lines) {
    const line = raw.trim();
    if (!/^set\s+/.test(line)) continue;
    const t = tokenizePan(line.replace(/^set\s+/, ''));
    let i;

    // IKE crypto profile
    if ((i = t.indexOf('ike-crypto-profiles')) !== -1 && t[i + 1]) {
      const p = panVpnIkeProfile(v, t[i + 1]);
      const f = t[i + 2];
      if (f === 'encryption') p.encryption = flattenTok(t[i + 3]);
      else if (f === 'hash') p.hash = flattenTok(t[i + 3]);
      else if (f === 'dh-group') p.dhGroup = flattenTok(t[i + 3]);
      else if (f === 'lifetime' && t[i + 3]) p.lifetime = { value: Number(t[i + 4]), unit: t[i + 3] };
      continue;
    }
    // IPsec crypto profile
    if ((i = t.indexOf('ipsec-crypto-profiles')) !== -1 && t[i + 1]) {
      const p = panVpnIpsecProfile(v, t[i + 1]);
      const f = t[i + 2];
      if (f === 'esp' || f === 'ah') {
        p.protocol = f;
        if (t[i + 3] === 'encryption') p.espEncryption = flattenTok(t[i + 4]);
        else if (t[i + 3] === 'authentication') p.espAuthentication = flattenTok(t[i + 4]);
      } else if (f === 'dh-group') p.dhGroup = t[i + 3] || null;
      else if (f === 'lifetime' && t[i + 3]) p.lifetime = { value: Number(t[i + 4]), unit: t[i + 3] };
      continue;
    }
    // IKE gateway
    if ((i = t.indexOf('gateway')) !== -1 && t[i - 1] === 'ike' && t[i + 1]) {
      const g = panVpnGateway(v, t[i + 1]);
      const r = t.slice(i + 2);
      if (r[0] === 'protocol') {
        if (r[1] === 'version') g.version = r[2] || null;
        else if (r[1] === 'ikev1' || r[1] === 'ikev2') {
          if (r[2] === 'exchange-mode') g.exchangeMode = r[3] || null;
          else if (r[2] === 'ike-crypto-profile') g.ikeCryptoProfile[r[1]] = r[3] || null;
          else if (r[2] === 'dpd' && r[3] === 'enable') g.dpd = r[4] === 'yes';
        }
      } else if (r[0] === 'protocol-common') {
        if (r[1] === 'nat-traversal' && r[2] === 'enable') g.natTraversal = r[3] === 'yes';
        else if (r[1] === 'passive-mode') g.passiveMode = r[2] === 'yes';
      } else if (r[0] === 'authentication') {
        // never read the key / certificate value - only the method
        if (r[1] === 'pre-shared-key') g.authType = 'pre-shared-key';
        else if (r[1] === 'certificate') g.authType = 'certificate';
      } else if (r[0] === 'peer-address') {
        if (r[1] === 'dynamic') g.peer = { kind: 'dynamic', value: null };
        else if (r[1] === 'ip' || r[1] === 'fqdn') g.peer = { kind: r[1], value: r[2] || null };
      } else if (r[0] === 'local-address') {
        if (r[1] === 'interface') g.local.interface = r[2] || null;
        else if (r[1] === 'ip') g.local.ip = r[2] || null;
      } else if (r[0] === 'disabled') g.disabled = r[1] === 'yes';
      continue;
    }
    // IPsec tunnel
    if ((i = t.indexOf('ipsec')) !== -1 && t[i - 1] === 'tunnel' && t[i + 1]) {
      const tun = panVpnTunnel(v, t[i + 1]);
      const r = t.slice(i + 2);
      if (r[0] === 'tunnel-interface') tun.tunnelInterface = r[1] || null;
      else if (r[0] === 'disabled') tun.disabled = r[1] === 'yes';
      else if (r[0] === 'auto-key') {
        if (r[1] === 'ike-gateway') flattenTok(r[2]).forEach(gw => panVpnPushUnique(tun.ikeGateways, gw));
        else if (r[1] === 'ipsec-crypto-profile') tun.ipsecCryptoProfile = r[2] || null;
        else if (r[1] === 'proxy-id' && r[2]) {
          const p = panVpnProxy(tun, r[2]);
          if (r[3] === 'local') p.local = r[4] || null;
          else if (r[3] === 'remote') p.remote = r[4] || null;
          else if (r[3] === 'protocol' && r[4]) p.protocol = r[4] === 'number' && r[5] ? `number ${r[5]}` : r[4];
        }
      }
      continue;
    }
    // Tunnel interface units
    if ((i = t.indexOf('units')) !== -1 && t[i - 1] === 'tunnel' && t[i - 2] === 'interface' && t[i + 1]) {
      const ti = panVpnTunnelIf(v, t[i + 1]);
      if (t[i + 2] === 'ip') ti.ip = flattenTok(t[i + 3])[0] || null;
      continue;
    }
    // logical-router static routes (virtual-router routes come from config.routes)
    if (t.includes('logical-router') && (i = t.indexOf('static-route')) !== -1 && t[i + 1]) {
      const name = t[i + 1];
      let route = lrByName.get(name);
      if (!route) { route = { _name: name, dest: null, iface: null }; lrByName.set(name, route); logicalRoutes.push(route); }
      const d = t.indexOf('destination'); if (d !== -1 && typeof t[d + 1] === 'string') route.dest = t[d + 1];
      const f = t.lastIndexOf('interface'); if (f !== -1 && typeof t[f + 1] === 'string') route.iface = t[f + 1];
      continue;
    }
    // GlobalProtect gateway
    if ((i = t.indexOf('global-protect-gateway')) !== -1 && t[i + 1]) {
      const gw = panVpnGp(v, t[i + 1]);
      const r = t.slice(i + 2);
      if (r[0] === 'remote-user-tunnel') gw.tunnelInterface = r[1] || null;
      else if (r[0] === 'local-address') {
        if (r[1] === 'interface') gw.local.interface = r[2] || null;
        else if (r[1] === 'ip') gw.local.ip = r[2] || null;
      } else if (r[0] === 'client-auth' && r[2] === 'authentication-profile') panVpnPushUnique(gw.authProfiles, r[3]);
      else if (r[0] === 'remote-user-tunnel-configs' && r[1]) {
        const c = panVpnGpConfig(gw, r[1]);
        if (r[2] === 'source-user') c.sourceUsers = flattenTok(r[3]);
        else if (r[2] === 'os') c.os = flattenTok(r[3]);
        else if (r[2] === 'ip-pool') c.ipPools = flattenTok(r[3]);
        else if (r[2] === 'split-tunneling') {
          if (r[3] === 'access-route') c.accessRoutes = flattenTok(r[4]);
          else if (r[3] === 'exclude-access-route') c.excludeRoutes = flattenTok(r[4]);
        }
      }
      continue;
    }
    // GlobalProtect portal
    if ((i = t.indexOf('global-protect-portal')) !== -1 && t[i + 1]) {
      const po = panVpnPortal(v, t[i + 1]);
      const r = t.slice(i + 2);
      // client-auth sits under portal-config (`portal-config client-auth <a> authentication-profile <p>`)
      const ci = r.indexOf('client-auth');
      if (ci !== -1 && r[ci + 2] === 'authentication-profile') panVpnPushUnique(po.authProfiles, r[ci + 3]);
      const li = r.indexOf('list');
      if (li !== -1 && r.includes('gateways')) flattenTok(r[li + 1]).forEach(gname => panVpnPushUnique(po.gateways, gname));
      continue;
    }
  }
  return panVpnFinish(v, config, logicalRoutes);
}

// ---------------- XML export ----------------
function pxChild(el, tag) {
  if (!el) return null;
  for (const c of el.children) if (c.tagName === tag) return c;
  return null;
}
function pxPath(el, path) {
  let cur = el;
  for (const tag of path.split('/')) { cur = pxChild(cur, tag); if (!cur) return null; }
  return cur;
}
function pxText(el) { const s = el ? el.textContent.trim() : ''; return s || null; }
function pxMembers(el) {
  if (!el) return [];
  const out = [];
  for (const c of el.children) if (c.tagName === 'member') { const s = c.textContent.trim(); if (s) out.push(s); }
  return out;
}
function pxEntries(el) { return el ? Array.from(el.children).filter(c => c.tagName === 'entry') : []; }
function pxLifetime(el) {
  if (!el) return null;
  const u = Array.from(el.children)[0];
  return u ? { value: Number(u.textContent.trim()), unit: u.tagName } : null;
}

function parsePanOSVpnXml(doc, config) {
  const v = panVpnEmpty();

  for (const e of doc.querySelectorAll('ike-crypto-profiles > entry')) {
    const name = e.getAttribute('name'); if (!name) continue;
    const p = panVpnIkeProfile(v, name);
    p.encryption = pxMembers(pxChild(e, 'encryption'));
    p.hash = pxMembers(pxChild(e, 'hash'));
    p.dhGroup = pxMembers(pxChild(e, 'dh-group'));
    p.lifetime = pxLifetime(pxChild(e, 'lifetime'));
  }
  for (const e of doc.querySelectorAll('ipsec-crypto-profiles > entry')) {
    const name = e.getAttribute('name'); if (!name) continue;
    const p = panVpnIpsecProfile(v, name);
    const esp = pxChild(e, 'esp'), ah = pxChild(e, 'ah');
    if (esp) {
      p.espEncryption = pxMembers(pxChild(esp, 'encryption'));
      p.espAuthentication = pxMembers(pxChild(esp, 'authentication'));
    } else if (ah) {
      p.protocol = 'ah';
      p.espAuthentication = pxMembers(pxChild(ah, 'authentication'));
    }
    p.dhGroup = pxText(pxChild(e, 'dh-group'));
    p.lifetime = pxLifetime(pxChild(e, 'lifetime'));
  }
  for (const e of doc.querySelectorAll('ike > gateway > entry')) {
    const name = e.getAttribute('name'); if (!name) continue;
    const g = panVpnGateway(v, name);
    const auth = pxChild(e, 'authentication');
    // method only - the <key> / certificate content is never read
    if (pxChild(auth, 'pre-shared-key')) g.authType = 'pre-shared-key';
    else if (pxChild(auth, 'certificate')) g.authType = 'certificate';
    const proto = pxChild(e, 'protocol');
    g.version = pxText(pxChild(proto, 'version'));
    for (const ver of ['ikev1', 'ikev2']) {
      const pv = pxChild(proto, ver);
      if (!pv) continue;
      g.ikeCryptoProfile[ver] = pxText(pxChild(pv, 'ike-crypto-profile'));
      if (ver === 'ikev1') g.exchangeMode = pxText(pxChild(pv, 'exchange-mode'));
      const en = pxPath(pv, 'dpd/enable');
      if (en) g.dpd = pxText(en) === 'yes';
    }
    const pc = pxChild(e, 'protocol-common');
    g.natTraversal = pxText(pxPath(pc, 'nat-traversal/enable')) === 'yes';
    g.passiveMode = pxText(pxChild(pc, 'passive-mode')) === 'yes';
    const peer = pxChild(e, 'peer-address');
    if (pxChild(peer, 'dynamic')) g.peer = { kind: 'dynamic', value: null };
    else if (pxChild(peer, 'fqdn')) g.peer = { kind: 'fqdn', value: pxText(pxChild(peer, 'fqdn')) };
    else if (pxChild(peer, 'ip')) g.peer = { kind: 'ip', value: pxText(pxChild(peer, 'ip')) };
    const local = pxChild(e, 'local-address');
    g.local.interface = pxText(pxChild(local, 'interface'));
    g.local.ip = pxText(pxChild(local, 'ip'));
    g.disabled = pxText(pxChild(e, 'disabled')) === 'yes';
  }
  for (const e of doc.querySelectorAll('tunnel > ipsec > entry')) {
    const name = e.getAttribute('name'); if (!name) continue;
    const tun = panVpnTunnel(v, name);
    tun.tunnelInterface = pxText(pxChild(e, 'tunnel-interface'));
    tun.disabled = pxText(pxChild(e, 'disabled')) === 'yes';
    const ak = pxChild(e, 'auto-key');
    for (const g of pxEntries(pxChild(ak, 'ike-gateway'))) panVpnPushUnique(tun.ikeGateways, g.getAttribute('name'));
    tun.ipsecCryptoProfile = pxText(pxChild(ak, 'ipsec-crypto-profile'));
    for (const pe of pxEntries(pxChild(ak, 'proxy-id'))) {
      const p = panVpnProxy(tun, pe.getAttribute('name'));
      p.local = pxText(pxChild(pe, 'local'));
      p.remote = pxText(pxChild(pe, 'remote'));
      const pr = pxChild(pe, 'protocol');
      const first = pr && Array.from(pr.children)[0];
      if (first) p.protocol = first.tagName === 'number' ? `number ${first.textContent.trim()}` : first.tagName;
    }
  }
  for (const e of doc.querySelectorAll('interface > tunnel > units > entry')) {
    const name = e.getAttribute('name'); if (!name) continue;
    const ti = panVpnTunnelIf(v, name);
    const ipEnt = pxEntries(pxChild(e, 'ip'))[0];
    ti.ip = ipEnt ? ipEnt.getAttribute('name') : null;
  }
  const logicalRoutes = [];
  for (const sr of doc.querySelectorAll('logical-router static-route > entry')) {
    logicalRoutes.push({
      _name: sr.getAttribute('name'),
      dest: pxText(pxChild(sr, 'destination')),
      iface: pxText(pxChild(sr, 'interface')),
    });
  }
  for (const e of doc.querySelectorAll('global-protect-gateway > entry')) {
    const name = e.getAttribute('name'); if (!name) continue;
    const gw = panVpnGp(v, name);
    gw.tunnelInterface = pxText(pxChild(e, 'remote-user-tunnel'));
    const local = pxChild(e, 'local-address');
    gw.local.interface = pxText(pxChild(local, 'interface'));
    gw.local.ip = pxText(pxChild(local, 'ip'));
    for (const ca of pxEntries(pxChild(e, 'client-auth'))) panVpnPushUnique(gw.authProfiles, pxText(pxChild(ca, 'authentication-profile')));
    for (const ce of pxEntries(pxChild(e, 'remote-user-tunnel-configs'))) {
      const c = panVpnGpConfig(gw, ce.getAttribute('name'));
      c.sourceUsers = pxMembers(pxChild(ce, 'source-user'));
      c.os = pxMembers(pxChild(ce, 'os'));
      c.ipPools = pxMembers(pxChild(ce, 'ip-pool'));
      c.accessRoutes = pxMembers(pxPath(ce, 'split-tunneling/access-route'));
      c.excludeRoutes = pxMembers(pxPath(ce, 'split-tunneling/exclude-access-route'));
    }
  }
  for (const e of doc.querySelectorAll('global-protect-portal > entry')) {
    const name = e.getAttribute('name'); if (!name) continue;
    const po = panVpnPortal(v, name);
    // client-auth sits under portal-config
    for (const ca of e.querySelectorAll('portal-config > client-auth > entry')) panVpnPushUnique(po.authProfiles, pxText(pxChild(ca, 'authentication-profile')));
    for (const g of e.querySelectorAll('gateways list > entry')) panVpnPushUnique(po.gateways, g.getAttribute('name'));
  }
  return panVpnFinish(v, config, logicalRoutes);
}
