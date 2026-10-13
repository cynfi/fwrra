// ============================================================
// PAN-OS VPN inventory: site-to-site IPsec + GlobalProtect
// ============================================================
// buildPanVpnInventory(config, options) -> Inventory | null (see
// shared/registry.js). Crypto / configuration weaknesses are FINDINGS only -
// they never change a score (user governance decision; spec
// docs/superpowers/specs/2026-10-13-panos-vpn-design.md). The only scored
// content is each tunnel zone's security rules, reused from panBuildRuleset().

// Tunable thresholds for the crypto findings.
const PANOS_VPN_CHECKS = {
  weakEncryption: ['des', '3des', 'null'],
  weakIntegrity: ['md5', 'sha1'],
  weakDhGroups: ['group1', 'group2', 'group5'],
  maxIkeLifetimeHours: 24,
  maxIpsecLifetimeHours: 8,
};

// PAN-OS built-in `default` profiles, used when a tunnel/gateway references
// `default` but the export omits it. Values from PAN-OS documentation; confirm
// against a real export (spec section 6).
const PANOS_BUILTIN_IKE = {
  name: 'default', builtin: true, encryption: ['aes-128-cbc', '3des'], hash: ['sha1'],
  dhGroup: ['group2'], lifetime: { value: 8, unit: 'hours' },
};
const PANOS_BUILTIN_IPSEC = {
  name: 'default', builtin: true, espEncryption: ['aes-128-cbc', '3des'], espAuthentication: ['sha1'],
  dhGroup: 'group2', lifetime: { value: 1, unit: 'hours' }, protocol: 'esp',
};
const PANOS_VPN_ROW_ID_BASE = 100000;

// ---- small helpers ----
function pvCell(text, tone, note) {
  const c = { text: text == null || text === '' ? '—' : String(text) };
  if (tone) c.tone = tone;
  if (note) c.note = note;
  return c;
}
function pvPlural(n, one, many) { return `${n} ${n === 1 ? one : (many || one + 's')}`; }
function pvUniq(arr) { return arr.filter((x, i) => x && arr.indexOf(x) === i); }
function pvLower(arr) { return (arr || []).map(x => String(x).toLowerCase()); }
function pvHours(lt) {
  if (!lt || !isFinite(lt.value)) return null;
  const f = { seconds: 1 / 3600, minutes: 1 / 60, hours: 1, days: 24 }[lt.unit];
  return f ? lt.value * f : null;
}
function pvLifetimeText(lt) { return lt ? `${lt.value} ${lt.unit}` : '—'; }
function pvIsAnyNet(x) { return x === 'any' || x === '0.0.0.0/0'; }
function pvIpToInt(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some(n => !isFinite(n))) return null;
  return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3];
}
// "a.b.c.d/n", "a-b" or a single address -> [start, end] (null if unparseable)
function pvPoolRange(s) {
  s = String(s || '').trim();
  if (s.includes('-')) {
    const [a, b] = s.split('-').map(pvIpToInt);
    return a != null && b != null ? [Math.min(a, b), Math.max(a, b)] : null;
  }
  const [addr, pfxStr] = s.split('/');
  const base = pvIpToInt(addr);
  if (base == null) return null;
  const pfx = pfxStr == null ? 32 : parseInt(pfxStr, 10);
  if (!(pfx >= 0 && pfx <= 32)) return null;
  const size = Math.pow(2, 32 - pfx);
  const start = Math.floor(base / size) * size;
  return [start, start + size - 1];
}
function pvPoolCount(s) { const r = pvPoolRange(s); return r ? r[1] - r[0] + 1 : 0; }

function pvIkeProfile(v, name) { return v.ikeCryptoProfiles[name] || (name === 'default' ? PANOS_BUILTIN_IKE : null); }
function pvIpsecProfile(v, name) { return v.ipsecCryptoProfiles[name] || (name === 'default' ? PANOS_BUILTIN_IPSEC : null); }

// IKE crypto profile name(s) a gateway actually negotiates with.
function pvGatewayProfileNames(g) {
  const v1 = g.ikeCryptoProfile.ikev1 || 'default';
  const v2 = g.ikeCryptoProfile.ikev2 || 'default';
  if (g.version === 'ikev2') return [v2];
  if (g.version === 'ikev1') return [v1];
  if (g.version === 'ikev2-preferred') return pvUniq([v2, v1]);
  const set = pvUniq([g.ikeCryptoProfile.ikev2, g.ikeCryptoProfile.ikev1]);
  return set.length ? set : ['default'];
}
function pvUsesIkev1(g) {
  if (g.version === 'ikev1' || g.version === 'ikev2-preferred') return true;
  if (g.version === 'ikev2') return false;
  return !!g.ikeCryptoProfile.ikev1 || !g.ikeCryptoProfile.ikev2;
}
function pvVersionText(g) {
  return { ikev1: 'IKEv1', ikev2: 'IKEv2', 'ikev2-preferred': 'IKEv2-preferred' }[g.version] || 'IKE version not set';
}
function pvExchangeModeText(g) {
  if (!pvUsesIkev1(g)) return 'n/a (IKEv2)';
  return g.exchangeMode || 'auto (default)';
}
function pvPeerText(g) {
  if (!g) return '—';
  if (g.peer.kind === 'dynamic') return 'dynamic';
  return g.peer.value || '—';
}
function pvProfileLabel(p, name) { return p && p.builtin ? 'default (built-in, not in export)' : name; }

// ---- crypto + gateway checks -> [{level, text}] ----
function pvIkeIssues(p) {
  const C = PANOS_VPN_CHECKS, out = [];
  if (p.builtin) out.push({ level: 'warn', text: 'uses the built-in default IKE crypto profile (not in export): aes-128-cbc/3des, sha1, group2' });
  for (const a of pvLower(p.encryption)) if (C.weakEncryption.includes(a)) out.push({ level: 'warn', text: `IKE profile ${p.name}: encryption ${a} is weak` });
  for (const a of pvLower(p.hash)) if (C.weakIntegrity.includes(a)) out.push({ level: 'warn', text: `IKE profile ${p.name}: hash ${a} is weak` });
  for (const gr of pvLower(p.dhGroup)) if (C.weakDhGroups.includes(gr)) out.push({ level: 'warn', text: `IKE profile ${p.name}: DH ${gr} is weak` });
  const h = pvHours(p.lifetime);
  if (h != null && h > C.maxIkeLifetimeHours) out.push({ level: 'warn', text: `IKE profile ${p.name}: lifetime ${h} h exceeds ${C.maxIkeLifetimeHours} h` });
  return out;
}
function pvIpsecIssues(p) {
  const C = PANOS_VPN_CHECKS, out = [];
  if (p.builtin) out.push({ level: 'warn', text: 'uses the built-in default IPsec crypto profile (not in export): aes-128-cbc/3des, sha1, group2' });
  const enc = pvLower(p.espEncryption), auth = pvLower(p.espAuthentication);
  for (const a of enc) if (C.weakEncryption.includes(a)) out.push({ level: 'warn', text: `IPsec profile ${p.name}: ESP encryption ${a} is weak` });
  for (const a of auth) if (C.weakIntegrity.includes(a)) out.push({ level: 'warn', text: `IPsec profile ${p.name}: ESP authentication ${a} is weak` });
  const nonGcm = enc.filter(a => !a.includes('gcm') && a !== 'null');
  if (p.protocol === 'esp' && (!auth.length || auth.includes('none')) && nonGcm.length) {
    out.push({ level: 'warn', text: `IPsec profile ${p.name}: no ESP integrity (authentication none with ${nonGcm.join('/')})` });
  }
  const dh = (p.dhGroup || '').toLowerCase();
  if (dh === 'no-pfs') out.push({ level: 'warn', text: `IPsec profile ${p.name}: no PFS (dh-group no-pfs)` });
  else if (C.weakDhGroups.includes(dh)) out.push({ level: 'warn', text: `IPsec profile ${p.name}: PFS ${dh} is weak` });
  const h = pvHours(p.lifetime);
  if (h != null && h > C.maxIpsecLifetimeHours) out.push({ level: 'warn', text: `IPsec profile ${p.name}: lifetime ${h} h exceeds ${C.maxIpsecLifetimeHours} h` });
  return out;
}
function pvGatewayIssues(v, g) {
  const out = [], n = g.name;
  if (pvUsesIkev1(g)) {
    const mode = g.exchangeMode || 'auto';
    if (mode === 'aggressive') out.push({ level: 'warn', text: `IKE gateway ${n}: IKEv1 aggressive mode (identity sent in clear; PSK hash can be cracked offline)` });
    else if (mode === 'auto') out.push({ level: 'info', text: `IKE gateway ${n}: exchange-mode auto (may accept aggressive mode as responder)` });
  }
  if (g.version === 'ikev1') out.push({ level: 'info', text: `IKE gateway ${n}: IKEv1 in use` });
  else if (g.version === 'ikev2-preferred') out.push({ level: 'info', text: `IKE gateway ${n}: IKEv1 fallback allowed (ikev2-preferred)` });
  if (g.authType === 'pre-shared-key') out.push({ level: 'info', text: `IKE gateway ${n}: pre-shared-key authentication` });
  if (g.peer.kind === 'dynamic') {
    out.push({ level: 'info', text: `IKE gateway ${n}: dynamic peer address` });
    if (g.authType === 'pre-shared-key') out.push({ level: 'warn', text: `IKE gateway ${n}: dynamic peer with pre-shared key (any peer holding the key can connect)` });
  }
  if (g.dpd === false) out.push({ level: 'info', text: `IKE gateway ${n}: dead peer detection disabled` });
  if (g.disabled) out.push({ level: 'info', text: `IKE gateway ${n} is disabled` });
  for (const pn of pvGatewayProfileNames(g)) {
    const p = pvIkeProfile(v, pn);
    if (!p) out.push({ level: 'warn', text: `IKE crypto profile ${pn} is not defined` });
    else out.push(...pvIkeIssues(p));
  }
  return out;
}

// Tunnel-interface / zone checks shared by IPsec tunnels and GP gateways.
function pvZoneOf(v, tunnelIf, out) {
  if (!tunnelIf) { out.push({ level: 'warn', text: 'no tunnel interface configured' }); return null; }
  const ti = v.tunnelInterfaces[tunnelIf];
  if (!ti) { out.push({ level: 'warn', text: `tunnel interface ${tunnelIf} is not defined` }); return null; }
  if (!ti.zone) { out.push({ level: 'warn', text: `tunnel interface ${tunnelIf} is not in any zone` }); return null; }
  return ti.zone;
}

// The zone's explicit rules (cloned with inventory-unique ids) + findings.
function pvAccess(rows, zone, idRef, out) {
  const active = rows.filter(r => r.type === 'rule');
  const mine = active.filter(r => (r.fromZones || []).includes(zone) || (r.toZones || []).includes(zone));
  if (!mine.length) out.push({ level: 'info', text: `zone ${zone} has no explicit security rules` });
  for (const r of mine) {
    if (r.inactive || r.scored.action !== 'permit') continue;
    const src = r.scored.srcResolved, dst = r.scored.dstResolved;
    if ((r.fromZones || []).includes(zone) && dst && dst.kind === 'any' && !dst.negated) {
      out.push({ level: 'warn', text: `rule ${r.aclName} allows destination any` });
    }
    if ((r.toZones || []).includes(zone) && src && src.kind === 'any' && !src.negated) {
      out.push({ level: 'warn', text: `rule ${r.aclName} allows source any` });
    }
  }
  const anyZone = active.filter(r => !r.inactive && ((r.fromZones || []).includes('any') || (r.toZones || []).includes('any'))).length;
  if (anyZone) out.push({ level: 'info', text: anyZone === 1 ? '1 rule uses zone any and also applies' : `${anyZone} rules use zone any and also apply` });
  return mine.map(r => Object.assign({}, r, { id: idRef.next++ }));
}

function pvFindingRows(list, subject) {
  return list.map(f => ({ cells: { level: pvCell(f.level, f.level === 'warn' ? 'warn' : 'dim'), subject, finding: f.text } }));
}
function pvRiskChip(ruleRows) {
  const top = ruleRows.reduce((m, r) => (!m || r.scored.score > m.scored.score ? r : m), null);
  if (!top) return null;
  const c = pvCell(`highest risk: ${top.scored.score} (${top.scored.band.label})`);
  c.risk = true; // hidden by the risk toggle
  return c;
}
const PV_SETTING_COLUMNS = [{ key: 'name', label: 'Setting' }, { key: 'value', label: 'Value' }];
const PV_FINDING_COLUMNS = [{ key: 'level', label: 'Level' }, { key: 'finding', label: 'Finding' }];
function pvSetting(name, value) { return { cells: { name, value: value && typeof value === 'object' ? value : pvCell(value) } }; }
function pvWeakTone(values, list) { return pvLower(values).some(x => list.includes(x)) ? 'warn' : null; }

// ---- site-to-site tunnel group ----
function pvTunnelGroup(v, t, rows, idRef) {
  const C = PANOS_VPN_CHECKS, out = [];
  const gwName = t.ikeGateways[0] || null;
  const g = gwName ? v.ikeGateways[gwName] : null;
  if (!gwName) out.push({ level: 'warn', text: 'no IKE gateway configured' });
  else if (!g) out.push({ level: 'warn', text: `IKE gateway ${gwName} is not defined` });
  else out.push(...pvGatewayIssues(v, g));

  const ipsecName = t.ipsecCryptoProfile || 'default';
  const ipsec = pvIpsecProfile(v, ipsecName);
  if (!ipsec) out.push({ level: 'warn', text: `IPsec crypto profile ${ipsecName} is not defined` });
  else out.push(...pvIpsecIssues(ipsec));

  const zone = pvZoneOf(v, t.tunnelInterface, out);

  const nets = [];
  for (const p of t.proxyIds) {
    nets.push({ cells: { type: `proxy-ID ${p.name}`, local: p.local || 'any', remote: p.remote || 'any', protocol: p.protocol || 'any' } });
    if (pvIsAnyNet(p.local || 'any')) out.push({ level: 'info', text: `proxy-ID ${p.name} uses any (0.0.0.0/0) on the local side` });
    if (pvIsAnyNet(p.remote || 'any')) out.push({ level: 'info', text: `proxy-ID ${p.name} uses any (0.0.0.0/0) on the remote side` });
  }
  for (const r of v.tunnelRoutes) {
    if (t.tunnelInterface && r.iface === t.tunnelInterface) nets.push({ cells: { type: 'route', local: '—', remote: r.dest || '—', protocol: 'any' } });
  }
  if (!nets.length && t.tunnelInterface) out.push({ level: 'info', text: `no proxy-IDs or routes over ${t.tunnelInterface}` });

  const access = zone ? pvAccess(rows, zone, idRef, out) : [];
  const disabled = t.disabled || (g && g.disabled);
  if (t.disabled) out.push({ level: 'info', text: 'tunnel is disabled' });

  // settings
  const ikeNames = g ? pvGatewayProfileNames(g) : [];
  const ikeProfiles = ikeNames.map(n => pvIkeProfile(v, n)).filter(Boolean);
  const ikeEnc = pvUniq([].concat(...ikeProfiles.map(p => p.encryption)));
  const ikeHash = pvUniq([].concat(...ikeProfiles.map(p => p.hash)));
  const ikeDh = pvUniq([].concat(...ikeProfiles.map(p => p.dhGroup)));
  const settings = [
    pvSetting('IKE gateway', gwName || '—'),
    pvSetting('Peer', g ? (g.peer.kind === 'fqdn' ? `${g.peer.value} (fqdn)` : pvPeerText(g)) : '—'),
    pvSetting('Local address', g ? (g.local.interface || g.local.ip || '—') + (g.local.interface && g.local.ip ? ` (${g.local.ip})` : '') : '—'),
    pvSetting('Authentication', g ? (g.authType || '—') : '—'),
    pvSetting('IKE version', g ? (g.version || 'not set (platform default)') : '—'),
    pvSetting('Exchange mode', g ? pvCell(pvExchangeModeText(g), (g.exchangeMode === 'aggressive' && pvUsesIkev1(g)) ? 'warn' : null) : '—'),
    pvSetting('NAT traversal', g ? (g.natTraversal ? 'enabled' : 'disabled') : '—'),
    pvSetting('Passive mode', g ? (g.passiveMode ? 'yes' : 'no') : '—'),
    pvSetting('Dead peer detection', g ? (g.dpd === null ? 'default' : g.dpd ? 'enabled' : 'disabled') : '—'),
    pvSetting('IKE crypto profile', ikeNames.map(n => pvProfileLabel(pvIkeProfile(v, n), n)).join(', ') || '—'),
    pvSetting('IKE encryption', pvCell(ikeEnc.join(', '), pvWeakTone(ikeEnc, C.weakEncryption))),
    pvSetting('IKE hash', pvCell(ikeHash.join(', '), pvWeakTone(ikeHash, C.weakIntegrity))),
    pvSetting('IKE DH group', pvCell(ikeDh.join(', '), pvWeakTone(ikeDh, C.weakDhGroups))),
    pvSetting('IKE lifetime', ikeProfiles.map(p => pvLifetimeText(p.lifetime)).join(', ') || '—'),
    pvSetting('IPsec crypto profile', pvProfileLabel(ipsec, ipsecName)),
    pvSetting('ESP encryption', ipsec ? pvCell(ipsec.espEncryption.join(', '), pvWeakTone(ipsec.espEncryption, C.weakEncryption)) : '—'),
    pvSetting('ESP authentication', ipsec ? pvCell(ipsec.espAuthentication.join(', '), pvWeakTone(ipsec.espAuthentication, C.weakIntegrity)) : '—'),
    pvSetting('PFS (DH group)', ipsec ? pvCell(ipsec.dhGroup, (ipsec.dhGroup === 'no-pfs' || C.weakDhGroups.includes(String(ipsec.dhGroup).toLowerCase())) ? 'warn' : null) : '—'),
    pvSetting('IPsec lifetime', ipsec ? pvLifetimeText(ipsec.lifetime) : '—'),
    pvSetting('Tunnel interface', t.tunnelInterface || '—'),
    pvSetting('Zone', zone || '—'),
  ];

  const warns = out.filter(f => f.level === 'warn').length;
  const summary = [
    pvCell(`peer: ${pvPeerText(g)}`),
    pvCell(g ? pvVersionText(g) : 'no IKE gateway', g ? null : 'warn'),
    pvCell(`zone: ${zone || '—'}`, zone ? 'dim' : 'warn'),
    pvCell(pvPlural(nets.length, 'network'), 'dim'),
  ];
  if (warns) summary.push(pvCell(pvPlural(warns, 'warning'), 'warn'));
  const risk = pvRiskChip(access); if (risk) summary.push(risk);
  if (disabled) summary.push(pvCell('disabled', 'dim'));

  const sections = [{ id: 'settings', heading: 'Settings', columns: PV_SETTING_COLUMNS, rows: settings }];
  if (nets.length) sections.push({
    id: 'networks', heading: 'Networks',
    columns: [{ key: 'type', label: 'Type' }, { key: 'local', label: 'Local' }, { key: 'remote', label: 'Remote' }, { key: 'protocol', label: 'Protocol' }],
    rows: nets,
  });
  if (zone) sections.push({ id: 'access', heading: 'Access rules', ruleRows: access });
  if (out.length) sections.push({ id: 'findings', heading: 'Findings', columns: PV_FINDING_COLUMNS, rows: pvFindingRows(out, `tunnel ${t.name}`) });

  return { group: { key: 'tun:' + t.name, title: t.name, summary, sections }, findings: pvFindingRows(out, `tunnel ${t.name}`) };
}

// ---- GlobalProtect gateway group ----
function pvSplitText(c) {
  const inc = c.accessRoutes.length > 0, exc = c.excludeRoutes.length > 0;
  if (inc && exc) return 'Enabled (include + exclude)';
  if (inc) return 'Enabled (include)';
  if (exc) return 'Enabled (exclude)';
  return 'Disabled';
}
function pvGpGroup(v, gw, rows, idRef, poolSeen) {
  const out = [];
  const zone = pvZoneOf(v, gw.tunnelInterface, out);
  const ccRows = [];
  let total = 0;
  for (const c of gw.configs) {
    const users = c.sourceUsers.length ? c.sourceUsers : ['any'];
    if (users.includes('any')) out.push({ level: 'warn', text: `client config ${c.name}: source user any` });
    const split = pvSplitText(c);
    if (split === 'Disabled') out.push({ level: 'info', text: `client config ${c.name}: split tunneling Disabled (full tunnel)` });
    for (const pool of c.ipPools) {
      total += pvPoolCount(pool);
      const r = pvPoolRange(pool);
      if (r) {
        for (const prev of poolSeen) {
          if (prev.cfg === c.name && prev.gw === gw.name) continue;
          if (r[0] <= prev.range[1] && prev.range[0] <= r[1]) {
            out.push({ level: 'warn', text: `client config ${c.name}: pool ${pool} overlaps ${prev.pool} (config ${prev.cfg}${prev.gw !== gw.name ? ' on gateway ' + prev.gw : ''})` });
          }
        }
        poolSeen.push({ gw: gw.name, cfg: c.name, pool, range: r });
      }
    }
    ccRows.push({ cells: {
      name: c.name, users: users.join(', '), os: c.os.length ? c.os.join(', ') : 'any',
      pools: c.ipPools.map(p => `${p} (${pvPoolCount(p)})`).join(', ') || '—',
      split: pvCell(split), access: c.accessRoutes.join(', ') || '—', exclude: c.excludeRoutes.join(', ') || '—',
    } });
  }
  const access = zone ? pvAccess(rows, zone, idRef, out) : [];
  const warns = out.filter(f => f.level === 'warn').length;
  const splits = pvUniq(gw.configs.map(pvSplitText));
  const summary = [
    pvCell(`zone: ${zone || '—'}`, zone ? 'dim' : 'warn'),
    pvCell(pvPlural(gw.configs.length, 'client config'), 'dim'),
    pvCell(`pools: ${total} addresses`, 'dim'),
    pvCell(`split: ${splits.join(', ') || '—'}`),
  ];
  if (warns) summary.push(pvCell(pvPlural(warns, 'warning'), 'warn'));
  const risk = pvRiskChip(access); if (risk) summary.push(risk);

  const sections = [
    { id: 'settings', heading: 'Settings', columns: PV_SETTING_COLUMNS, rows: [
      pvSetting('Tunnel interface', gw.tunnelInterface || '—'),
      pvSetting('Zone', zone || '—'),
      pvSetting('Local address', gw.local.interface || gw.local.ip || '—'),
      pvSetting('Authentication profiles', gw.authProfiles.join(', ') || '—'),
    ] },
    { id: 'client-configs', heading: 'Client configs', columns: [
      { key: 'name', label: 'Config' }, { key: 'users', label: 'Source users' }, { key: 'os', label: 'OS' },
      { key: 'pools', label: 'IP pools' }, { key: 'split', label: 'Split tunneling' },
      { key: 'access', label: 'Access routes' }, { key: 'exclude', label: 'Exclude routes' },
    ], rows: ccRows },
  ];
  if (zone) sections.push({ id: 'access', heading: 'Access rules', ruleRows: access });
  if (out.length) sections.push({ id: 'findings', heading: 'Findings', columns: PV_FINDING_COLUMNS, rows: pvFindingRows(out, `GP gateway ${gw.name}`) });
  return { group: { key: 'gp:' + gw.name, title: gw.name, summary, sections }, findings: pvFindingRows(out, `GP gateway ${gw.name}`) };
}

// ---- inventory ----
function buildPanVpnInventory(config, options) {
  const v = config.vpn;
  if (!v) return null;
  const tunnels = Object.keys(v.ipsecTunnels).map(k => v.ipsecTunnels[k]);
  const gateways = Object.keys(v.ikeGateways).map(k => v.ikeGateways[k]);
  const gps = Object.keys(v.gpGateways).map(k => v.gpGateways[k]);
  const portals = Object.keys(v.gpPortals).map(k => v.gpPortals[k]);
  if (!tunnels.length && !gateways.length && !gps.length && !portals.length) return null;

  const rows = panBuildRuleset(config, options || {});
  const idRef = { next: PANOS_VPN_ROW_ID_BASE };
  const allFindings = [];
  const sections = [];

  const tGroups = tunnels.map(t => pvTunnelGroup(v, t, rows, idRef));
  tGroups.forEach(x => allFindings.push(...x.findings));
  if (tGroups.length) sections.push({ id: 'site-to-site', heading: 'Site-to-site IPsec tunnels', groupLabel: 'Tunnel', groups: tGroups.map(x => x.group) });

  const poolSeen = [];
  const gGroups = gps.map(gw => pvGpGroup(v, gw, rows, idRef, poolSeen));
  gGroups.forEach(x => allFindings.push(...x.findings));
  if (gGroups.length) sections.push({ id: 'globalprotect', heading: 'GlobalProtect gateways', groupLabel: 'Gateway', groups: gGroups.map(x => x.group) });

  // IKE gateways (orphans visible)
  if (gateways.length) {
    const usedBy = (name) => tunnels.filter(t => t.ikeGateways.includes(name)).map(t => t.name);
    sections.push({
      id: 'ike-gateways', heading: 'IKE gateways',
      columns: [
        { key: 'name', label: 'Gateway' }, { key: 'version', label: 'Version' }, { key: 'mode', label: 'Exchange mode' },
        { key: 'peer', label: 'Peer' }, { key: 'auth', label: 'Authentication' }, { key: 'profile', label: 'IKE profile' },
        { key: 'usedBy', label: 'Used by tunnels' }, { key: 'status', label: 'Status' },
      ],
      rows: gateways.map(g => ({ cells: {
        name: g.name, version: g.version || 'not set', mode: pvCell(pvExchangeModeText(g), g.exchangeMode === 'aggressive' && pvUsesIkev1(g) ? 'warn' : null),
        peer: pvPeerText(g), auth: g.authType || '—', profile: pvGatewayProfileNames(g).join(', '),
        usedBy: usedBy(g.name).join(', ') || '—', status: g.disabled ? 'disabled' : 'enabled',
      } })),
    });
    for (const g of gateways) {
      if (usedBy(g.name).length) continue;
      const list = [{ level: 'info', text: 'not used by any tunnel' }].concat(pvGatewayIssues(v, g));
      allFindings.push(...pvFindingRows(list, `IKE gateway ${g.name}`));
    }
  }

  // crypto profiles (defined, plus referenced built-in defaults)
  const ikeUsers = {}, ipsecUsers = {};
  for (const g of gateways) for (const n of pvGatewayProfileNames(g)) (ikeUsers[n] = ikeUsers[n] || []).push(g.name);
  for (const t of tunnels) { const n = t.ipsecCryptoProfile || 'default'; (ipsecUsers[n] = ipsecUsers[n] || []).push(t.name); }
  const profRows = [];
  const issuesCell = (list) => { const n = list.filter(f => f.level === 'warn').length; return n ? pvCell(pvPlural(n, 'weak setting'), 'warn') : pvCell('—'); };
  const ikeList = Object.keys(v.ikeCryptoProfiles).map(k => v.ikeCryptoProfiles[k]);
  if (ikeUsers.default && !v.ikeCryptoProfiles.default) ikeList.push(PANOS_BUILTIN_IKE);
  for (const p of ikeList) profRows.push({ cells: {
    name: p.builtin ? 'default (built-in)' : p.name, type: 'IKE', encryption: p.encryption.join(', ') || '—',
    integrity: p.hash.join(', ') || '—', dh: p.dhGroup.join(', ') || '—', lifetime: pvLifetimeText(p.lifetime),
    usedBy: (ikeUsers[p.name] || []).join(', ') || '—', issues: issuesCell(pvIkeIssues(p)),
  } });
  const ipsecList = Object.keys(v.ipsecCryptoProfiles).map(k => v.ipsecCryptoProfiles[k]);
  if (ipsecUsers.default && !v.ipsecCryptoProfiles.default) ipsecList.push(PANOS_BUILTIN_IPSEC);
  for (const p of ipsecList) profRows.push({ cells: {
    name: p.builtin ? 'default (built-in)' : p.name, type: 'IPsec', encryption: p.espEncryption.join(', ') || '—',
    integrity: p.espAuthentication.join(', ') || '—', dh: p.dhGroup || '—', lifetime: pvLifetimeText(p.lifetime),
    usedBy: (ipsecUsers[p.name] || []).join(', ') || '—', issues: issuesCell(pvIpsecIssues(p)),
  } });
  if (profRows.length) sections.push({
    id: 'crypto-profiles', heading: 'Crypto profiles',
    columns: [
      { key: 'name', label: 'Profile' }, { key: 'type', label: 'Type' }, { key: 'encryption', label: 'Encryption' },
      { key: 'integrity', label: 'Integrity' }, { key: 'dh', label: 'DH / PFS' }, { key: 'lifetime', label: 'Lifetime' },
      { key: 'usedBy', label: 'Used by' }, { key: 'issues', label: 'Issues' },
    ],
    rows: profRows,
  });

  if (portals.length) sections.push({
    id: 'gp-portals', heading: 'GlobalProtect portals',
    columns: [{ key: 'name', label: 'Portal' }, { key: 'auth', label: 'Auth profiles' }, { key: 'gateways', label: 'Gateways' }],
    rows: portals.map(p => ({ cells: { name: p.name, auth: p.authProfiles.join(', ') || '—', gateways: p.gateways.join(', ') || '—' } })),
  });

  sections.push({
    id: 'findings', heading: 'Findings',
    columns: [{ key: 'level', label: 'Level' }, { key: 'subject', label: 'Subject' }, { key: 'finding', label: 'Finding' }],
    rows: allFindings,
  });

  return { title: 'VPN tunnels', sections };
}
