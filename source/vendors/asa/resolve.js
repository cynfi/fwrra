// ============================================================
// Resolver: turns parsed config into fully-resolved, scored rules
// ============================================================

// Legacy `name` alias -> { address: ip, name: alias } (or the token unchanged).
function asaAlias(config, token) {
  const names = config.names || {};
  if (token != null && Object.prototype.hasOwnProperty.call(names, token)) return { address: names[token], name: token };
  return { address: token };
}

// An object/group the config never defines (or an object with no address
// definition we understand). Scored as `any` (assumeAny) so an audit errs high
// instead of treating the reference as a single address.
function asaUnresolved(name) {
  return { kind: 'literal', address: name, name, unresolved: true, assumeAny: true };
}

function asaInlineMember(config, mem) {
  if (mem.kind === 'host') {
    const a = asaAlias(config, mem.address);
    return a.name ? { kind: 'host', address: a.address, name: a.name } : { kind: 'host', address: mem.address };
  }
  if (mem.kind === 'subnet' && mem.ipv6) return { kind: 'subnet', address: mem.address, prefixLen: mem.prefixLen, ipv6: true };
  if (mem.kind === 'subnet') {
    const a = asaAlias(config, mem.address);
    const r = { kind: 'subnet', address: a.address, mask: mem.mask, prefixLen: maskToPrefixLen(mem.mask) };
    if (a.name) r.name = a.name;
    return r;
  }
  return { kind: 'literal', address: '?' };
}

// `path` holds the names on the current resolution path only, so a real cycle
// (A -> B -> A) is cut, while the same object reached through two different
// sub-groups (a "diamond") still resolves to its real definition.
function resolveNetworkRef(config, kind, name, path) {
  path = path || new Set();
  if (path.has(name)) return { kind: 'literal', address: name, name, cyclic: true };
  const next = new Set(path);
  next.add(name);

  if (kind === 'object') {
    const obj = config.objects[name];
    if (!obj || obj.type !== 'network' || !obj.kind) return asaUnresolved(name);
    if (obj.kind === 'subnet' && obj.ipv6) return { kind: 'subnet', address: obj.address, prefixLen: obj.prefixLen, ipv6: true, name };
    if (obj.kind === 'subnet') return { kind: 'subnet', address: obj.address, mask: obj.mask, prefixLen: maskToPrefixLen(obj.mask), name };
    if (obj.kind === 'host') return { kind: 'host', address: obj.address, name };
    if (obj.kind === 'range') return { kind: 'range', start: obj.start, end: obj.end, name };
    if (obj.kind === 'fqdn') return { kind: 'fqdn', address: obj.address, name };
    return asaUnresolved(name);
  }
  if (kind === 'group') {
    const grp = config.groups[name];
    if (!grp || grp.type !== 'network') return asaUnresolved(name);
    const members = grp.members.map(mem => {
      if (mem.ref === 'object') return resolveNetworkRef(config, 'object', mem.name, next);
      if (mem.ref === 'group') return resolveNetworkRef(config, 'group', mem.name, next);
      if (mem.ref === 'inline') return asaInlineMember(config, mem);
      return { kind: 'literal', address: '?' };
    });
    return { kind: 'group', name, members };
  }
  return asaUnresolved(name);
}

function resolveEndpoint(config, endpoint) {
  if (!endpoint) return { kind: 'unknown' };
  if (endpoint.kind === 'any') return { kind: 'any' };
  if (endpoint.kind === 'host') {
    const a = asaAlias(config, endpoint.address);
    return a.name ? { kind: 'host', address: a.address, name: a.name } : { kind: 'host', address: endpoint.address };
  }
  if (endpoint.kind === 'interface') {
    // `interface <nameif>`: the ASA interface's own address (to-the-box)
    const iface = (config.interfaces || {})[endpoint.name];
    return { kind: 'host', address: (iface && iface.ip) || `interface ${endpoint.name}`, name: `interface ${endpoint.name}` };
  }
  if (endpoint.kind === 'subnet' && endpoint.ipv6) return { kind: 'subnet', address: endpoint.address, prefixLen: endpoint.prefixLen, ipv6: true };
  if (endpoint.kind === 'subnet') {
    const a = asaAlias(config, endpoint.address);
    const r = { kind: 'subnet', address: a.address, mask: endpoint.mask, prefixLen: maskToPrefixLen(endpoint.mask) };
    if (a.name) r.name = a.name;
    return r;
  }
  if (endpoint.kind === 'object') return resolveNetworkRef(config, 'object', endpoint.name);
  if (endpoint.kind === 'group') return resolveNetworkRef(config, 'group', endpoint.name);
  if (endpoint.kind === 'literal') return { kind: 'literal', address: endpoint.address, unresolved: true, assumeAny: true };
  return { kind: 'unknown' };
}

// ASA prints well-known ports by name in `show running-config` (`eq ssh`,
// `eq www`, `range ftp-data ftp`). The shared risk table is keyed by number,
// so names are translated here (Cisco's ASA literal port table, per protocol).
const ASA_PORT_NAMES = {
  tcp: {
    aol: 5190, bgp: 179, chargen: 19, cifs: 3020, 'citrix-ica': 1494, cmd: 514, ctiqbe: 2748,
    daytime: 13, discard: 9, domain: 53, echo: 7, exec: 512, finger: 79, ftp: 21, 'ftp-data': 20,
    gopher: 70, h323: 1720, hostname: 101, http: 80, https: 443, ident: 113, imap4: 143, irc: 194,
    kerberos: 750, klogin: 543, kshell: 544, ldap: 389, ldaps: 636, login: 513, lotusnotes: 1352,
    lpd: 515, 'netbios-ssn': 139, nfs: 2049, nntp: 119, 'pcanywhere-data': 5631, 'pim-auto-rp': 496,
    pop2: 109, pop3: 110, pptp: 1723, rsh: 514, rtsp: 554, sip: 5060, smtp: 25, sqlnet: 1521,
    ssh: 22, sunrpc: 111, tacacs: 49, talk: 517, telnet: 23, uucp: 540, whois: 43, www: 80,
  },
  udp: {
    biff: 512, bootpc: 68, bootps: 67, cifs: 3020, discard: 9, dnsix: 195, domain: 53, echo: 7,
    http: 80, isakmp: 500, kerberos: 750, 'mobile-ip': 434, nameserver: 42, 'netbios-dgm': 138,
    'netbios-ns': 137, nfs: 2049, ntp: 123, 'pcanywhere-status': 5632, 'pim-auto-rp': 496,
    radius: 1645, 'radius-acct': 1646, rip: 520, 'secureid-udp': 5510, sip: 5060, snmp: 161,
    snmptrap: 162, sunrpc: 111, syslog: 514, tacacs: 49, talk: 517, tftp: 69, time: 37,
    vxlan: 4789, who: 513, www: 80, xdmcp: 177,
  },
};

// Protocol literals and numbers -> one canonical name (Cisco's protocol literal
// table: `ipsec` = esp, `pptp` = gre; numbers to their names).
const ASA_PROTOCOL_ALIASES = {
  ipsec: 'esp', pptp: 'gre',
  0: 'ip', 1: 'icmp', 2: 'igmp', 4: 'ipinip', 6: 'tcp', 9: 'igrp', 17: 'udp', 47: 'gre', 50: 'esp',
  51: 'ah', 58: 'icmp6', 88: 'eigrp', 89: 'ospf', 94: 'nos', 103: 'pim', 108: 'pcp', 109: 'snp', 132: 'sctp',
};
function asaCanonicalProtocol(protocol) {
  const p = String(protocol == null ? 'ip' : protocol).toLowerCase();
  return ASA_PROTOCOL_ALIASES[p] || p;
}

// Port value (number or ASA name) -> port number string; unknown names are
// kept as written so they still display.
function asaPortNumber(protocol, port) {
  if (port == null) return null;
  const s = String(port).toLowerCase();
  if (/^\d+$/.test(s)) return s;
  const table = ASA_PORT_NAMES[protocol] || {};
  const n = table[s] != null ? table[s] : (ASA_PORT_NAMES.tcp[s] != null ? ASA_PORT_NAMES.tcp[s] : ASA_PORT_NAMES.udp[s]);
  return n != null ? String(n) : String(port);
}

// (protocol, destination port spec) -> service combos. `tcp-udp` expands to one
// combo per protocol. eq -> that port; range -> a range (scored on the worst
// flagged port inside it); a range covering every port, lt/gt/neq, or no spec
// -> any destination port (conservative).
function asaServiceCombos(protocol, spec) {
  const canon = asaCanonicalProtocol(protocol);
  const protos = canon === 'tcp-udp' ? ['tcp', 'udp'] : [canon];
  return protos.map(p => {
    if (spec && spec.op === 'eq') return { protocol: p, destPort: asaPortNumber(p, spec.port) };
    if (spec && spec.op === 'range') {
      const lo = asaPortNumber(p, spec.start), hi = asaPortNumber(p, spec.end);
      if (/^\d+$/.test(lo) && /^\d+$/.test(hi) && Math.min(+lo, +hi) <= 1 && Math.max(+lo, +hi) >= 65535) {
        return { protocol: p, destPort: null }; // the whole port space
      }
      return { protocol: p, destPort: lo, destPortEnd: hi, isRange: true };
    }
    return { protocol: p, destPort: null };
  });
}

// Resolve a service reference (object / object-group) down to a flat list of
// {protocol, destPort, destPortEnd?, isRange?} combos.
function resolveServiceRef(config, ref, seen) {
  seen = seen || new Set();
  if (!ref) return [];
  if (ref.ref === 'object') {
    if (seen.has('obj:' + ref.name)) return [];
    seen.add('obj:' + ref.name);
    const obj = config.objects[ref.name];
    if (!obj || obj.type !== 'service') return [{ protocol: 'tcp', destPort: null, unresolved: true, name: ref.name }];
    return asaServiceCombos(obj.protocol, obj.destSpec).map(c => Object.assign(c, { name: ref.name }));
  }
  if (ref.ref === 'group') {
    if (seen.has('grp:' + ref.name)) return [];
    seen.add('grp:' + ref.name);
    const grp = config.groups[ref.name];
    if (!grp) return [{ protocol: 'tcp', destPort: null, unresolved: true, name: ref.name }];
    let results = [];
    for (const mem of grp.members) {
      if (mem.ref === 'object') results = results.concat(resolveServiceRef(config, { ref: 'object', name: mem.name }, seen));
      else if (mem.ref === 'group') results = results.concat(resolveServiceRef(config, { ref: 'group', name: mem.name }, seen));
      else if (mem.ref === 'inline') results = results.concat(asaServiceCombos(mem.protocol, mem.destSpec));
    }
    return results;
  }
  return [];
}

// Resolve the protocol field of an ACL entry (literal / object / object-group protocol type)
function resolveProtocolRef(config, protoRef, seen) {
  seen = seen || new Set();
  if (!protoRef) return ['ip'];
  if (protoRef.ref === 'literal') return [protoRef.name];
  if (protoRef.ref === 'object') {
    const obj = config.objects[protoRef.name];
    return obj && obj.protocol ? [obj.protocol] : ['ip'];
  }
  if (protoRef.ref === 'group') {
    if (seen.has(protoRef.name)) return [];
    seen.add(protoRef.name);
    const grp = config.groups[protoRef.name];
    if (!grp) return ['ip'];
    let protos = [];
    for (const mem of grp.members) {
      if (mem.ref === 'inline') protos.push(mem.protocol);
      else if (mem.ref === 'group') protos = protos.concat(resolveProtocolRef(config, { ref: 'group', name: mem.name }, seen));
    }
    return protos.length ? protos : ['ip'];
  }
  return ['ip'];
}

// Build a flat list of service combos for a rule from the ACL entry's protocol
// field, its destination port spec, and/or its service object/object-group.
function resolveRuleServices(config, entry) {
  // Case 1: destination service object/object-group (`permit tcp A B object-group SVC`)
  if (entry.service) {
    // An icmp-type object-group in the ICMP argument (`permit icmp A B
    // object-group ICMP-TYPES`) narrows ICMP types; the protocol stays ICMP.
    const g = entry.service.ref === 'group' ? config.groups[entry.service.name] : null;
    if (g && g.type === 'icmp-type') {
      return resolveProtocolRef(config, entry.protocol).map(p => ({ protocol: asaCanonicalProtocol(p), destPort: null }));
    }
    const svcList = resolveServiceRef(config, entry.service);
    if (svcList.length) {
      return svcList.map(s => {
        const c = { protocol: s.protocol || 'tcp', destPort: s.destPort };
        if (s.isRange) { c.destPortEnd = s.destPortEnd; c.isRange = true; }
        return c;
      });
    }
  }
  // Case 2: a SERVICE object/object-group in the protocol position
  // (`permit object-group SVC A B` / `permit object SVC A B`) carries the ports
  // itself - resolve it as a service, not just for its protocol names.
  const pr = entry.protocol;
  if (pr && pr.ref === 'group' && config.groups[pr.name] && config.groups[pr.name].type === 'service') {
    const list = resolveServiceRef(config, { ref: 'group', name: pr.name });
    if (list.length) return list.map(s => { const c = Object.assign({}, s); delete c.name; delete c.unresolved; return c; });
  }
  if (pr && pr.ref === 'object' && config.objects[pr.name] && config.objects[pr.name].type === 'service') {
    return resolveServiceRef(config, { ref: 'object', name: pr.name }).map(s => { const c = Object.assign({}, s); delete c.name; return c; });
  }
  // Case 3: protocol literal / protocol object-group, with an optional port spec
  const protocols = resolveProtocolRef(config, entry.protocol);
  let combos = [];
  for (const proto of protocols) combos = combos.concat(asaServiceCombos(proto, entry.destPort));
  return combos.length ? combos : [{ protocol: 'ip', destPort: null }];
}

// Risk for one service combo. A port RANGE scores as the worst flagged port
// inside it (as PAN-OS does), so `range 1024 65535` carries RDP/SQL/etc.
// instead of its first port. ICMPv6 scores like ICMP.
function asaServiceRisk(combo) {
  const p = combo.protocol;
  if (combo.isRange && combo.destPort != null && combo.destPortEnd != null) {
    const a = parseInt(combo.destPort, 10), b = parseInt(combo.destPortEnd, 10);
    if (isFinite(a) && isFinite(b)) {
      const lo = Math.min(a, b), hi = Math.max(a, b);
      let worst = null;
      for (const key of Object.keys(SERVICE_RISK_TABLE)) {
        const slash = key.indexOf('/');
        const port = parseInt(key.slice(slash + 1), 10);
        if (key.slice(0, slash) === p && port >= lo && port <= hi) {
          const e = SERVICE_RISK_TABLE[key];
          if (!worst || e.score > worst.score) worst = e;
        }
      }
      if (worst) return worst;
      return { score: DEFAULT_SERVICE_RISK, name: `${p}/${lo}-${hi}`, note: 'Port range, no flagged port inside' };
    }
  }
  if (p === 'icmp6' && combo.destPort == null) return Object.assign({}, lookupServiceRisk('icmp', null), { name: 'ICMPv6' });
  return lookupServiceRisk(p, combo.destPort);
}

function scopeContainsMultipleHosts(resolvedEndpoint) {
  if (resolvedEndpoint.kind !== 'group') return false;
  return resolvedEndpoint.members.length > 1;
}

// Auto-detect firewall role: internet-facing if any interface's security-level
// classifies as the internet edge (e.g. an outside interface at level 0);
// otherwise internal segmentation.
function detectASARole(config) {
  for (const name of Object.keys(config.interfaces)) {
    if (trustClassFromLevel(config.interfaces[name].securityLevel) === 'internet') return 'internet-facing';
  }
  return 'internal';
}

// Direction of an ACE from the interface/direction it is applied on. ASA ACLs
// are bound to an interface + direction rather than a src/dst zone pair, so the
// applied interface *is* the source zone for an inbound ACL and the destination
// zone for an outbound one. This mirrors the ASA higher->lower mental model:
// an inbound ACL on the inside (high-trust) interface is egress-to-internet; an
// inbound ACL on the outside (internet) interface is ingress.
function asaDirection(config, ifName, aclDir, role) {
  if (role === 'internal') return 'internal';
  const cls = trustClassFromLevel(config.interfaces[ifName] ? config.interfaces[ifName].securityLevel : null);
  if (aclDir === 'in') { // applied interface is the source zone
    if (cls === 'internet') return 'ingress';
    if (cls === 'internal') return 'egress';
    return 'internal';
  }
  // 'out': applied interface is the destination zone
  if (cls === 'internet') return 'egress';
  if (cls === 'internal') return 'ingress';
  return 'internal';
}

// Compute risk for a single ACL entry, given the traffic `direction`
// (ingress/egress/internal) inferred from where the ACL is applied.
function scoreEntry(config, entry, direction) {
  if (entry.remark) return null; // remarks aren't scored
  const logging = classifyLogging(entry);
  if (entry.action !== 'permit') {
    return {
      action: entry.action,
      score: 0,
      band: riskBand(0),
      exposure: { score: 0, label: 'deny', direction },
      service: { score: 0, name: 'n/a' },
      // Resolved for display/export even though a deny scores 0 (otherwise the
      // table and CSV show '?' for a deny rule's source/destination/service).
      services: resolveRuleServices(config, entry),
      srcResolved: resolveEndpoint(config, entry.src),
      dstResolved: resolveEndpoint(config, entry.dst),
      direction,
      logging,
    };
  }

  const srcResolved = resolveEndpoint(config, entry.src);
  const dstResolved = resolveEndpoint(config, entry.dst);
  const srcScope = classifyEndpointScope(srcResolved);
  const dstScope = classifyEndpointScope(dstResolved);

  const serviceCombos = resolveRuleServices(config, entry);
  // "any port" = IP, or tcp/udp with no destination-port restriction. ICMP,
  // GRE, ESP, ... have no ports, so they don't get the any-port bump.
  const isAnyPort = servicesAreUnrestricted(serviceCombos);

  // worst-case service risk across all resolved protocol/port combos. Looked up
  // before exposure because exposure's subnet-penalty treatment depends on
  // this service's subnetPenaltyEligible flag.
  let worstService = { score: 0, name: 'n/a', note: '' };
  for (const combo of serviceCombos) {
    const r = asaServiceRisk(combo);
    if (r.score > worstService.score) worstService = r;
  }

  const exposure = computeExposureScore(srcScope, dstScope, isAnyPort, !!worstService.subnetPenaltyEligible, direction);
  const { combined, subnetPenaltyApplied, subnetPenalty } = combineRisk(
    exposure.score, worstService.score, srcScope, dstScope, !!worstService.subnetPenaltyEligible
  );

  return {
    action: entry.action,
    score: combined,
    band: riskBand(combined),
    exposure,
    service: worstService,
    subnetPenaltyApplied,
    subnetPenalty,
    services: serviceCombos,
    srcResolved,
    dstResolved,
    srcScope,
    dstScope,
    direction,
    logging,
  };
}

// Small labels shown next to a rule's action (row.tags, rendered by ui.js).
function asaEntryTags(entry, app) {
  const tags = [];
  if (app && app.controlPlane) {
    tags.push({ label: 'CONTROL-PLANE', title: 'Applied with control-plane: filters traffic TO the ASA itself, not through traffic.' });
  }
  if (entry.user) tags.push({ label: 'USER', title: `Identity firewall: ${entry.user.kind} ${entry.user.value}` });
  const sg = [entry.srcSecurityGroup && `source ${entry.srcSecurityGroup.kind} ${entry.srcSecurityGroup.value}`,
    entry.dstSecurityGroup && `destination ${entry.dstSecurityGroup.kind} ${entry.dstSecurityGroup.value}`].filter(Boolean);
  if (sg.length) tags.push({ label: 'SGT', title: `TrustSec security group: ${sg.join('; ')}` });
  if (entry.timeRange) tags.push({ label: 'TIME-RANGE', title: `Active only during time-range ${entry.timeRange}` });
  return tags;
}

// Build the full list of rules-to-display: real ACL entries (on applied ACLs only)
// plus synthesized implicit-permit entries for unprotected higher->lower security interface pairs.
// Default-order sort key for an applied ACL's interface: most-secure interface first,
// then least-secure. Interfaces with equal security level are tie-broken by name (lowest first).
function interfaceOrderKey(config, ifName) {
  const iface = config.interfaces[ifName];
  const level = iface && iface.securityLevel !== null ? iface.securityLevel : -1;
  return { level, name: ifName };
}

// Normalized rule record for buyback matching. srcintf/dstintf are left empty
// (wildcard) because matching is already scoped to a single ACL by the caller,
// whose ACEs share one applied interface. Services are resolved for denies too,
// so the matcher can see which ports a deny ACE blocks.
function asaBuybackRecord(config, entry, index) {
  const srcResolved = resolveEndpoint(config, entry.src);
  const dstResolved = resolveEndpoint(config, entry.dst);
  const services = resolveRuleServices(config, entry);
  return {
    index,
    action: entry.action,
    enabled: !entry.inactive,
    srcintf: [],
    dstintf: [],
    srcResolved,
    dstResolved,
    services,
    isAnyPort: servicesAreUnrestricted(services),
    isAnyDest: dstResolved.kind === 'any',
  };
}

function buildRuleset(config, options) {
  options = options || {};
  const role = options.firewallRole || detectASARole(config);
  const rows = [];

  // Determine which ACLs are actually applied, and how: inbound/outbound on an
  // interface, control-plane (to-the-box), or global (inbound on every interface).
  const appliedAcls = new Set(config.accessGroups.map(ag => ag.aclName));
  const aclApplication = {}; // aclName -> [{interface, direction, global, controlPlane}]
  for (const ag of config.accessGroups) {
    if (!aclApplication[ag.aclName]) aclApplication[ag.aclName] = [];
    aclApplication[ag.aclName].push({
      interface: ag.global ? 'global' : ag.interface,
      direction: ag.direction,
      global: !!ag.global,
      controlPlane: !!ag.controlPlane,
    });
  }

  let ruleId = 0;
  for (const aclName of Object.keys(config.acls)) {
    if (!appliedAcls.has(aclName)) continue; // exclude ACLs not bound to any interface

    const applications = aclApplication[aclName];

    // Buyback matching is scoped to this ACL (its ACEs are evaluated in order,
    // first-match, on a shared applied interface — so a deny ACE before a broad
    // permit ACE within the same ACL carves ports/geo out of it). Build records
    // over the ACL's scored ACEs and compute each permit ACE's buyback credit
    // (direction-independent), keyed by the entry object.
    const aceEntries = config.acls[aclName].filter(e => !e.remark);
    const aclRecords = aceEntries.map((e, i) => asaBuybackRecord(config, e, i));
    const creditByEntry = new Map();
    aclRecords.forEach((rec, i) => {
      if (rec.action === 'permit') creditByEntry.set(aceEntries[i], computeRuleBuyback(rec, aclRecords));
    });

    // Per-ACL line number, restarting at 1 for each ACL, in original config order.
    // Remarks and inactive ACEs consume a number, exactly like the line numbers
    // in `show access-list`, so the numbers match the device.
    let seq = 0;

    for (const entry of config.acls[aclName]) {
      seq += 1;
      if (entry.remark) {
        rows.push({ id: ruleId++, type: 'remark', aclName, ruleNumber: seq, text: entry.remark });
        continue;
      }

      const ruleNumber = seq;
      const buyback = creditByEntry.get(entry);
      // Direction (and therefore the score) can differ per application when the
      // same ACL is bound to multiple interfaces, so score inside the loop.
      for (const app of applications) {
        const orderKey = interfaceOrderKey(config, app.interface);
        // A global rule applies inbound on every interface, the internet edge
        // included, so it is scored as ingress (the conservative direction).
        const direction = app.global ? (role === 'internal' ? 'internal' : 'ingress')
          : asaDirection(config, app.interface, app.direction, role);
        const scored = scoreEntry(config, entry, direction);
        // Buyback credit is direction-independent; the in-context floor uses this
        // application's own exposure/score.
        if (buyback) Object.assign(scored, applyBuyback(scored, buyback));
        // Policy verdict (gate, independent of the score).
        scored.policyVerdict = evaluatePolicy({
          action: scored.action,
          direction: scored.direction,
          services: scored.services,
          isAnyPort: servicesAreUnrestricted(scored.services),
        });
        rows.push({
          id: ruleId++,
          type: 'rule',
          aclName,
          ruleNumber,
          entry,
          scored,
          interface: app.interface,
          direction: app.direction,
          // Strict: an ACL only knows the interface it is bound to. Inbound = that
          // interface is the source side; outbound = the destination side. A
          // global ACL is inbound on every interface (wildcard source zone).
          fromZones: app.global ? ['any'] : (app.direction === 'in' ? [app.interface] : []),
          toZones: !app.global && app.direction === 'out' ? [app.interface] : [],
          implicit: false,
          inactive: !!entry.inactive,
          tags: asaEntryTags(entry, app),
          defaultOrder: { level: orderKey.level, ifName: orderKey.name, ruleNumber },
        });
      }
    }
  }

  // Synthesize the implicit permit (Cisco: "traffic from a higher security
  // interface to a lower security interface is allowed through by default"):
  // - only for interfaces that can pass through traffic (not management-only,
  //   not shut down);
  // - not when the source interface has an inbound (non-control-plane) ACL;
  // - not at all once a global ACL exists: Cisco's order of operations is
  //   interface rule -> global rule -> implicit deny;
  // - equal security levels too when `same-security-traffic permit
  //   inter-interface` is configured.
  const hasGlobal = config.accessGroups.some(ag => ag.global);
  const sameSecurity = !!(config.flags && config.flags.sameSecurityInter);
  const ifNames = Object.keys(config.interfaces).filter(nm => {
    const f = config.interfaces[nm];
    return f.securityLevel !== null && f.securityLevel !== undefined && !f.managementOnly && !f.shutdown;
  });
  const protectedInbound = new Set(); // interfaces that have an inbound through-traffic ACL applied
  for (const ag of config.accessGroups) {
    if (ag.direction === 'in' && !ag.global && !ag.controlPlane) protectedInbound.add(ag.interface);
  }

  for (const highIf of (hasGlobal ? [] : ifNames)) {
    const highLevel = config.interfaces[highIf].securityLevel;
    for (const lowIf of ifNames) {
      if (highIf === lowIf) continue;
      const lowLevel = config.interfaces[lowIf].securityLevel;
      if (highLevel < lowLevel) continue;
      if (highLevel === lowLevel && !sameSecurity) continue; // equal levels need same-security-traffic
      // Traffic flows from highIf (ingress on high side) to lowIf. It is blocked only if
      // highIf has an inbound ACL applied (which would replace the implicit permit with explicit rules).
      if (protectedInbound.has(highIf)) continue;
      const scored = {
        action: 'permit',
        score: 100,
        band: riskBand(100),
        exposure: { score: 100, label: 'any ↔ any (implicit)' },
        service: { score: 0, name: 'any' },
        services: [{ protocol: 'ip', destPort: null }],
        srcResolved: { kind: 'any' },
        dstResolved: { kind: 'any' },
        srcScope: { kind: 'any' },
        dstScope: { kind: 'any' },
        logging: {
          flagged: true,
          severity: 'high',
          label: 'No logging',
          detail: 'Implicit permit — there is no ACE to attach a log directive to, so this traffic is never logged.',
        },
      };
      const highOrder = interfaceOrderKey(config, highIf);
      const note = highLevel === lowLevel
        ? `No inbound ACL on '${highIf}' and same-security-traffic permit inter-interface is enabled — traffic to '${lowIf}' (same level ${lowLevel}) is implicitly permitted.`
        : `No inbound ACL on '${highIf}' (level ${highLevel}) — default ASA behavior implicitly permits all traffic to '${lowIf}' (level ${lowLevel}).`;
      rows.push({
        id: ruleId++,
        type: 'rule',
        aclName: null,
        ruleNumber: null,
        entry: { action: 'permit', protocol: { ref: 'literal', name: 'ip' }, src: { kind: 'any' }, dst: { kind: 'any' } },
        scored,
        interface: `${highIf} → ${lowIf}`,
        direction: 'implicit',
        fromZones: [highIf],
        toZones: [lowIf],
        implicit: true,
        implicitNote: note,
        // Implicit rules sort after all explicit rules for their source interface, grouped by that interface's security order.
        defaultOrder: { level: highOrder.level, ifName: highOrder.name, ruleNumber: Infinity },
      });
    }
  }

  return rows;
}

// ============================================================
// ASA-specific logging classification
// ============================================================
// ASA log directive grammar: "log [level] [interval secs]" | "log disable" |
// "log default". Cisco: with no log option (= `log default`) the ASA still logs
// every DENIED packet with syslog 106023; a bare `log` switches the ACE to
// 106100 with hit counts. So on ASA a deny is only silent with `log disable`,
// while a permit without `log` produces no per-ACE message. The resulting
// shape - { flagged, severity, label, detail } - is the vendor-neutral
// contract ui.js expects, and SYSLOG_LEVEL_NAMES (shared/logging.js) supplies
// the universal level-name lookup.

// Classifies an ACE's logging configuration for display + flagging.
// Returns { flagged, label, detail } where `flagged` means "no effective per-hit logging".
function classifyLogging(entry) {
  const setting = entry.logSetting;
  const isDeny = entry.action === 'deny';

  if (!setting || setting.mode === 'default-behavior') {
    const how = setting ? "'log default'" : 'No log keyword';
    if (isDeny) {
      return {
        flagged: false,
        severity: 'none',
        label: 'Default (106023)',
        detail: `${how} — the ASA logs each denied packet with syslog 106023 by default. Add 'log' for message 106100 with per-ACE hit counts and an interval.`,
      };
    }
    return {
      flagged: true,
      severity: 'medium',
      label: 'No logging',
      detail: `${how} — this permit generates no per-hit syslog message.`,
    };
  }
  if (setting.mode === 'disabled') {
    return {
      flagged: true,
      severity: isDeny ? 'high' : 'medium',
      label: 'Logging disabled',
      detail: `'log disable' explicitly suppresses syslog messages for this ACE${isDeny ? ' — denied traffic will be silent' : ''}.`,
    };
  }
  // mode === 'level'
  const name = SYSLOG_LEVEL_NAMES[setting.level] ?? 'Unknown';
  const isBareDefaultLog = setting.level === 6;
  return {
    flagged: false,
    severity: 'none',
    label: isBareDefaultLog ? `Default (6 – ${name})` : `${setting.level} – ${name}`,
    detail: isBareDefaultLog
      ? "Bare 'log' keyword — ASA defaults to level 6 (Informational)."
      : `Explicit log level ${setting.level} (${name}).`,
  };
}

// ============================================================
// Vendor detection + registration
// ============================================================
// Confidence score that a given config blob is Cisco ASA. Markers are ASA-
// exclusive grammar; the boot/asdm image lines are especially unambiguous.
// ui.js compares this against every other registered vendor's detect() and
// uses the highest scorer, so exact magnitude matters less than being clearly
// above every non-ASA config's score (which should be ~0 for these markers).
function detectASAConfig(text) {
  let score = 0;
  if (/^\s*access-list\s+\S+\s+(extended|remark)\s/m.test(text)) score += 3;
  if (/^\s*access-group\s+\S+\s+((in|out)\s+interface\s|global\b)/m.test(text)) score += 3;
  if (/^\s*nameif\s+\S+/m.test(text)) score += 2;
  if (/^\s*security-level\s+\d+/m.test(text)) score += 2;
  if (/^\s*boot\s+system\s+disk\d+:/m.test(text)) score += 2; // ASA image boot line
  if (/^\s*asdm\s+image\s+disk\d+:/m.test(text)) score += 2;   // ASDM GUI image line
  if (/^\s*object\s+network\s+\S+/m.test(text)) score += 1;
  // FortiOS/other block grammar should never appear in an ASA config; if it
  // does, this isn't ASA.
  if (/^\s*config\s+firewall\s+policy\b/m.test(text)) score = 0;
  return score;
}

registerVendor({
  id: 'asa',
  label: 'Cisco ASA',
  detect: detectASAConfig,
  parse: parseASAConfig,
  buildRuleset: buildRuleset,
  detectRole: detectASARole,
  buildInventory: buildVpnInventory,
});
