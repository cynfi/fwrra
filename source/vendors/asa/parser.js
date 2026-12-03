// ============================================================
// ASA Config Parser
// Parses: names/name aliases, interface (nameif, security-level, ip address,
//         management-only, shutdown), same-security-traffic, object network/
//         service, object-group network/service/protocol/icmp-type,
//         access-list extended/remark, access-group (in|out interface
//         [control-plane|per-user-override] and global)
// Grammar per the Cisco ASA 9.16-9.18 CLI configuration guides.
// ============================================================

function parseASAConfig(text) {
  const lines = text.split('\n').map(l => l.replace(/\r$/, ''));

  const objects = {};       // name -> {type:'network'|'service', kind, ...}
  const groups = {};        // name -> {type:'network'|'service'|'protocol'|'icmp-type', members:[...]}
  const interfaces = {};    // nameif -> {securityLevel, physical, ip, managementOnly, shutdown}
  const acls = {};          // acl name -> [entries]
  const accessGroups = [];  // {aclName, direction, interface, global?, controlPlane?, perUserOverride?}
  const names = {};         // legacy `name <ip> <alias>`: alias -> ip
  const flags = { sameSecurityInter: false, sameSecurityIntra: false };

  let i = 0;
  const n = lines.length;

  function peekIndentedBlock(startIdx) {
    // collect subsequent lines that start with whitespace (sub-config)
    const block = [];
    let j = startIdx + 1;
    while (j < n) {
      const l = lines[j];
      if (/^\s+\S/.test(l)) {
        block.push(l.trim());
        j++;
      } else {
        break;
      }
    }
    return { block, nextIdx: j };
  }

  while (i < n) {
    const raw = lines[i];
    const line = raw.trim();
    const topLevel = !/^\s/.test(raw);

    if (!line || line.startsWith('!') || line.startsWith('#')) { i++; continue; }

    let m;

    // ---- legacy name aliases: `name 10.1.1.0 SERVERS [description ...]` ----
    if (topLevel && (m = line.match(/^name\s+(\S+)\s+(\S+)/))) {
      names[m[2]] = m[1];
      i++;
      continue;
    }

    // ---- interface / nameif / security-level ----
    if (/^interface\s+/.test(line)) {
      const { block, nextIdx } = peekIndentedBlock(i);
      let nameif = null, secLevel = null, ip = null, managementOnly = false, shutdown = false;
      const physical = line.replace(/^interface\s+/, '');
      for (const bl of block) {
        let mm;
        if ((mm = bl.match(/^nameif\s+(\S+)/))) nameif = mm[1];
        else if ((mm = bl.match(/^security-level\s+(\d+)/))) secLevel = parseInt(mm[1], 10);
        else if ((mm = bl.match(/^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s/))) ip = mm[1];
        else if (bl === 'management-only') managementOnly = true;
        else if (bl === 'shutdown') shutdown = true;
      }
      if (nameif) {
        // Cisco: "The default security level is 0. If you name an interface
        // 'inside' and do not set the security level explicitly, the ASA sets
        // the security level to 100."
        const defaulted = secLevel === null;
        if (defaulted) secLevel = nameif === 'inside' ? 100 : 0;
        interfaces[nameif] = { securityLevel: secLevel, securityLevelDefaulted: defaulted, physical, ip, managementOnly, shutdown };
      }
      i = nextIdx;
      continue;
    }

    // ---- same-security-traffic ----
    if (/^same-security-traffic\s+permit\s+inter-interface\b/.test(line)) { flags.sameSecurityInter = true; i++; continue; }
    if (/^same-security-traffic\s+permit\s+intra-interface\b/.test(line)) { flags.sameSecurityIntra = true; i++; continue; }

    // ---- object network ----
    // `show running-config` re-opens an object later to print its auto NAT
    // (`object network X` / ` nat (inside,outside) ...`), so a repeated block
    // MERGES into the existing object instead of replacing it.
    if ((m = line.match(/^object\s+network\s+(\S+)/))) {
      const name = m[1];
      const { block, nextIdx } = peekIndentedBlock(i);
      const obj = (objects[name] && objects[name].type === 'network') ? objects[name] : { type: 'network', name, kind: null };
      for (const bl of block) {
        let mm;
        if ((mm = bl.match(/^host\s+(\S+)/))) { obj.kind = 'host'; obj.address = mm[1]; }
        else if ((mm = bl.match(/^subnet\s+(\S+)\s+(\S+)/))) { obj.kind = 'subnet'; obj.address = mm[1]; obj.mask = mm[2]; obj.ipv6 = false; }
        else if ((mm = bl.match(/^subnet\s+([0-9a-fA-F:.]*:[0-9a-fA-F:.]*)\/(\d{1,3})\s*$/))) {
          obj.kind = 'subnet'; obj.address = mm[1]; obj.prefixLen = parseInt(mm[2], 10); obj.ipv6 = true;
        }
        else if ((mm = bl.match(/^range\s+(\S+)\s+(\S+)/))) { obj.kind = 'range'; obj.start = mm[1]; obj.end = mm[2]; }
        else if ((mm = bl.match(/^fqdn\s+(?:v4\s+|v6\s+)?(\S+)/))) { obj.kind = 'fqdn'; obj.address = mm[1]; }
        else if (/^nat\s/.test(bl)) obj.nat = true;
      }
      objects[name] = obj;
      i = nextIdx;
      continue;
    }

    if ((m = line.match(/^object\s+service\s+(\S+)/))) {
      const name = m[1];
      const { block, nextIdx } = peekIndentedBlock(i);
      const obj = { type: 'service', name, protocol: null, srcSpec: null, destSpec: null, icmpType: null };
      for (const bl of block) {
        const mm = bl.match(/^service\s+(.+)$/);
        if (mm) Object.assign(obj, parseServiceTokens(tokenize(mm[1])));
      }
      objects[name] = obj;
      i = nextIdx;
      continue;
    }

    // ---- object-group network/service/protocol ----
    if ((m = line.match(/^object-group\s+network\s+(\S+)/))) {
      const name = m[1];
      const { block, nextIdx } = peekIndentedBlock(i);
      const grp = { type: 'network', name, members: [] };
      for (const bl of block) {
        let mm;
        if ((mm = bl.match(/^network-object\s+object\s+(\S+)/))) grp.members.push({ ref: 'object', name: mm[1] });
        else if ((mm = bl.match(/^network-object\s+host\s+(\S+)/))) grp.members.push({ ref: 'inline', kind: 'host', address: mm[1] });
        else if ((mm = bl.match(/^network-object\s+([0-9a-fA-F:.]*:[0-9a-fA-F:.]*)\/(\d{1,3})\s*$/))) {
          grp.members.push({ ref: 'inline', kind: 'subnet', address: mm[1], prefixLen: parseInt(mm[2], 10), ipv6: true });
        }
        else if ((mm = bl.match(/^network-object\s+(\S+)\s+(\S+)/))) grp.members.push({ ref: 'inline', kind: 'subnet', address: mm[1], mask: mm[2] });
        else if ((mm = bl.match(/^group-object\s+(\S+)/))) grp.members.push({ ref: 'group', name: mm[1] });
      }
      groups[name] = grp;
      i = nextIdx;
      continue;
    }

    if ((m = line.match(/^object-group\s+service\s+(\S+)(?:\s+(tcp|udp|tcp-udp))?/))) {
      const name = m[1];
      const proto = m[2] || null;
      const { block, nextIdx } = peekIndentedBlock(i);
      const grp = { type: 'service', name, protoHint: proto, members: [] };
      for (const bl of block) {
        let mm;
        if ((mm = bl.match(/^service-object\s+object\s+(\S+)/))) grp.members.push({ ref: 'object', name: mm[1] });
        else if ((mm = bl.match(/^service-object\s+(.+)$/))) {
          grp.members.push(Object.assign({ ref: 'inline' }, parseServiceTokens(tokenize(mm[1]))));
        }
        else if ((mm = bl.match(/^port-object\s+(.+)$/))) {
          // typed group (`object-group service NAME tcp|udp|tcp-udp`): the group's
          // protocol applies to every port-object
          const ps = parsePortSpec(tokenize(mm[1]), 0);
          if (ps) grp.members.push({ ref: 'inline', protocol: proto || 'tcp', srcSpec: null, destSpec: ps.spec, icmpType: null });
        }
        else if ((mm = bl.match(/^group-object\s+(\S+)/))) grp.members.push({ ref: 'group', name: mm[1] });
      }
      groups[name] = grp;
      i = nextIdx;
      continue;
    }

    if ((m = line.match(/^object-group\s+protocol\s+(\S+)/))) {
      const name = m[1];
      const { block, nextIdx } = peekIndentedBlock(i);
      const grp = { type: 'protocol', name, members: [] };
      for (const bl of block) {
        let mm;
        if ((mm = bl.match(/^protocol-object\s+(\S+)/))) grp.members.push({ ref: 'inline', protocol: mm[1] });
        else if ((mm = bl.match(/^group-object\s+(\S+)/))) grp.members.push({ ref: 'group', name: mm[1] });
      }
      groups[name] = grp;
      i = nextIdx;
      continue;
    }

    if ((m = line.match(/^object-group\s+icmp-type\s+(\S+)/))) {
      const name = m[1];
      const { block, nextIdx } = peekIndentedBlock(i);
      const grp = { type: 'icmp-type', name, members: [] };
      for (const bl of block) {
        let mm;
        if ((mm = bl.match(/^icmp-object\s+(\S+)/))) grp.members.push({ ref: 'inline', icmpType: mm[1] });
        else if ((mm = bl.match(/^group-object\s+(\S+)/))) grp.members.push({ ref: 'group', name: mm[1] });
      }
      groups[name] = grp;
      i = nextIdx;
      continue;
    }

    // ---- access-list extended (single line form; optional `line N`) ----
    if ((m = line.match(/^access-list\s+(\S+)\s+(?:line\s+\d+\s+)?extended\s+(.+)$/))) {
      const aclName = m[1];
      const rest = m[2];
      if (!acls[aclName]) acls[aclName] = [];
      const entry = parseACLLine(rest, groups);
      entry.raw = line;
      entry.aclName = aclName;
      acls[aclName].push(entry);
      i++;
      continue;
    }

    // ---- access-list remark ----
    if ((m = line.match(/^access-list\s+(\S+)\s+(?:line\s+\d+\s+)?remark\s+(.*)$/))) {
      const aclName = m[1];
      if (!acls[aclName]) acls[aclName] = [];
      acls[aclName].push({ remark: m[2], aclName });
      i++;
      continue;
    }

    // ---- access-group ----
    // `access-group ACL global` applies the ACL inbound on every interface;
    // `... interface X control-plane` filters to-the-box traffic only.
    if ((m = line.match(/^access-group\s+(\S+)\s+global\b/))) {
      accessGroups.push({ aclName: m[1], direction: 'in', interface: null, global: true });
      i++;
      continue;
    }
    if ((m = line.match(/^access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)(.*)$/))) {
      accessGroups.push({
        aclName: m[1], direction: m[2], interface: m[3],
        controlPlane: /\bcontrol-plane\b/.test(m[4]),
        perUserOverride: /\bper-user-override\b/.test(m[4]),
      });
      i++;
      continue;
    }

    i++;
  }

  return { objects, groups, interfaces, acls, accessGroups, names, flags, ...parseASAVpn(lines) };
}

// Identity-firewall and TrustSec arguments (Cisco ACL templates):
//   ... protocol [user_argument] [security_group_argument] source ...
//   ... [security_group_argument] destination ...
// user_argument: user X | user-group X | object-group-user X
// security_group_argument: security-group name X | security-group tag N | object-group-security X
function parseIdentityArgs(tokens, idx, entry, side) {
  for (;;) {
    const t = tokens[idx];
    if (side === 'src' && (t === 'user' || t === 'user-group' || t === 'object-group-user') && tokens[idx + 1]) {
      entry.user = { kind: t, value: tokens[idx + 1] };
      idx += 2;
    } else if (t === 'security-group' && (tokens[idx + 1] === 'name' || tokens[idx + 1] === 'tag') && tokens[idx + 2]) {
      entry[side === 'src' ? 'srcSecurityGroup' : 'dstSecurityGroup'] = { kind: tokens[idx + 1], value: tokens[idx + 2] };
      idx += 3;
    } else if (t === 'object-group-security' && tokens[idx + 1]) {
      entry[side === 'src' ? 'srcSecurityGroup' : 'dstSecurityGroup'] = { kind: 'object-group-security', value: tokens[idx + 1] };
      idx += 2;
    } else {
      return idx;
    }
  }
}

// Parses the remainder of an "access-list ... extended ..." line. `groups`
// (object-groups defined earlier in the config) disambiguates a service
// object-group in the SOURCE port position from a destination network group.
function parseACLLine(rest, groups) {
  groups = groups || {};
  const tokens = tokenize(rest);
  let idx = 0;
  const entry = {
    action: null, protocol: null, src: null, dst: null, service: null, logSetting: null, logInterval: null,
    disabled: false, inactive: false, user: null, srcSecurityGroup: null, dstSecurityGroup: null,
    srcService: null, timeRange: null,
  };

  entry.action = tokens[idx++]; // permit / deny

  // protocol: could be a keyword (tcp/udp/icmp/ip/esp/gre...), "object <name>", or "object-group <name>"
  if (tokens[idx] === 'object') {
    entry.protocol = { ref: 'object', name: tokens[idx + 1] };
    idx += 2;
  } else if (tokens[idx] === 'object-group') {
    entry.protocol = { ref: 'group', name: tokens[idx + 1] };
    idx += 2;
  } else {
    entry.protocol = { ref: 'literal', name: tokens[idx] };
    idx += 1;
  }

  // identity firewall / TrustSec arguments before the source address
  idx = parseIdentityArgs(tokens, idx, entry, 'src');

  // source
  const srcResult = parseEndpoint(tokens, idx);
  entry.src = srcResult.endpoint;
  idx = srcResult.nextIdx;

  // source port: an operator, or a service object-group (Cisco's port_argument)
  const srcPortResult = parsePortSpec(tokens, idx);
  if (srcPortResult) { entry.srcPort = srcPortResult.spec; idx = srcPortResult.nextIdx; }
  else if (tokens[idx] === 'object-group' && groups[tokens[idx + 1]] && groups[tokens[idx + 1]].type === 'service') {
    entry.srcService = { ref: 'group', name: tokens[idx + 1] };
    idx += 2;
  }

  // TrustSec argument before the destination address
  idx = parseIdentityArgs(tokens, idx, entry, 'dst');

  // destination
  const dstResult = parseEndpoint(tokens, idx);
  entry.dst = dstResult.endpoint;
  idx = dstResult.nextIdx;

  // destination port / service object-group / icmp type
  if (tokens[idx] === 'object-group' ) {
    entry.service = { ref: 'group', name: tokens[idx + 1] };
    idx += 2;
  } else if (tokens[idx] === 'object') {
    entry.service = { ref: 'object', name: tokens[idx + 1] };
    idx += 2;
  } else {
    const dstPortResult = parsePortSpec(tokens, idx);
    if (dstPortResult) { entry.destPort = dstPortResult.spec; idx = dstPortResult.nextIdx; }
    else if (tokens[idx] && /^(echo|echo-reply|unreachable|time-exceeded|traceroute)/.test(tokens[idx])) {
      entry.icmpType = tokens[idx];
      idx++;
    }
  }

  // trailing flags
  // ASA syntax: log [level] [interval secs]  |  log disable  |  log default
  //   bare "log"        -> level defaults to 6 (informational)
  //   "log disable"      -> logging explicitly turned off for this ACE
  //   "log default"      -> same as no log option (denied packets -> syslog 106023)
  //   "log <0-7>"        -> explicit numeric level
  // plus `time-range NAME` and `inactive`.
  while (idx < tokens.length) {
    if (tokens[idx] === 'log') {
      idx++;
      if (tokens[idx] === 'disable') {
        entry.logSetting = { mode: 'disabled' };
        idx++;
      } else if (tokens[idx] === 'default') {
        entry.logSetting = { mode: 'default-behavior' };
        idx++;
      } else if (tokens[idx] && /^[0-7]$/.test(tokens[idx])) {
        entry.logSetting = { mode: 'level', level: parseInt(tokens[idx], 10) };
        idx++;
      } else {
        entry.logSetting = { mode: 'level', level: 6 }; // bare "log" = informational
      }
      // optional trailing "interval <seconds>"
      if (tokens[idx] === 'interval' && tokens[idx + 1]) {
        entry.logInterval = parseInt(tokens[idx + 1], 10);
        idx += 2;
      }
    }
    else if (tokens[idx] === 'time-range' && tokens[idx + 1]) { entry.timeRange = tokens[idx + 1]; idx += 2; }
    else if (tokens[idx] === 'disable') { entry.disabled = true; idx++; }
    else if (tokens[idx] === 'inactive') { entry.inactive = true; idx++; }
    else idx++;
  }

  return entry;
}

function tokenize(s) {
  return s.trim().split(/\s+/);
}

const ASA_IPV4_RE = /^\d+\.\d+\.\d+\.\d+$/;
const ASA_IPV6_PREFIX_RE = /^([0-9a-fA-F:.]*:[0-9a-fA-F:.]*)\/(\d{1,3})$/;
const ASA_ENDPOINT_KEYWORDS = new Set(['any', 'any4', 'any6', 'host', 'interface', 'object', 'object-group',
  'eq', 'neq', 'lt', 'gt', 'range', 'log', 'inactive', 'time-range']);

// Address forms (Cisco ACL chapter): any | any4 | any6 | host ip | ip mask |
// ipv6-address/prefix | interface name | object name | object-group name, plus
// the legacy `name` alias in place of an IPv4 address (`host ALIAS`,
// `ALIAS mask`), resolved in resolve.js.
function parseEndpoint(tokens, idx) {
  const t = tokens[idx];
  if (t === 'any' || t === 'any4' || t === 'any6') {
    return { endpoint: { kind: 'any' }, nextIdx: idx + 1 };
  }
  if (t === 'host') {
    return { endpoint: { kind: 'host', address: tokens[idx + 1] }, nextIdx: idx + 2 };
  }
  if (t === 'interface') {
    return { endpoint: { kind: 'interface', name: tokens[idx + 1] }, nextIdx: idx + 2 };
  }
  if (t === 'object-group') {
    return { endpoint: { kind: 'group', name: tokens[idx + 1] }, nextIdx: idx + 2 };
  }
  if (t === 'object') {
    return { endpoint: { kind: 'object', name: tokens[idx + 1] }, nextIdx: idx + 2 };
  }
  let m;
  if (t && (m = t.match(ASA_IPV6_PREFIX_RE))) {
    return { endpoint: { kind: 'subnet', address: m[1], prefixLen: parseInt(m[2], 10), ipv6: true }, nextIdx: idx + 1 };
  }
  // "IP MASK" subnet form (or a legacy `name` alias followed by a mask)
  if (t && !ASA_ENDPOINT_KEYWORDS.has(t) && tokens[idx + 1] && ASA_IPV4_RE.test(tokens[idx + 1])) {
    return { endpoint: { kind: 'subnet', address: t, mask: tokens[idx + 1] }, nextIdx: idx + 2 };
  }
  // fallback: a single token we couldn't classify
  return { endpoint: { kind: 'literal', address: t }, nextIdx: idx + 1 };
}

function parsePortSpec(tokens, idx) {
  const t = tokens[idx];
  if (t === 'eq') return { spec: { op: 'eq', port: tokens[idx + 1] }, nextIdx: idx + 2 };
  if (t === 'range') return { spec: { op: 'range', start: tokens[idx + 1], end: tokens[idx + 2] }, nextIdx: idx + 3 };
  if (t === 'lt') return { spec: { op: 'lt', port: tokens[idx + 1] }, nextIdx: idx + 2 };
  if (t === 'gt') return { spec: { op: 'gt', port: tokens[idx + 1] }, nextIdx: idx + 2 };
  if (t === 'neq') return { spec: { op: 'neq', port: tokens[idx + 1] }, nextIdx: idx + 2 };
  return null;
}

// Parses the body of a `service ...` (object service) or `service-object ...`
// line: "<proto> [source <op> ..] [destination <op> ..]", the legacy form
// "<proto> <op> .." (an operator with no keyword is the DESTINATION port), or
// "icmp <type>". <op> is eq/range/lt/gt/neq (parsePortSpec). Port values stay as
// written (names like `ssh` are translated in resolve.js).
function parseServiceTokens(tokens) {
  const out = { protocol: tokens[0] || null, srcSpec: null, destSpec: null, icmpType: null };
  let i = 1;
  while (i < tokens.length) {
    const t = tokens[i];
    if (t === 'source' || t === 'destination') {
      const r = parsePortSpec(tokens, i + 1);
      if (r) {
        if (t === 'source') out.srcSpec = r.spec; else out.destSpec = r.spec;
        i = r.nextIdx;
      } else i++;
      continue;
    }
    const r = parsePortSpec(tokens, i);
    if (r) { out.destSpec = r.spec; i = r.nextIdx; continue; }
    if (/^icmp/.test(out.protocol || '') && !out.icmpType) out.icmpType = t;
    i++;
  }
  return out;
}
