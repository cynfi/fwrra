// ============================================================
// Risk Scoring Engine
// ============================================================

// Well-known risky ports/protocols -> risk value (0-100)
// Tunable table. Keyed by "protocol/port" or protocol name for whole-protocol risk.
//
// subnetPenaltyEligible: true marks services where a *raw CIDR subnet* endpoint
// (as opposed to an explicit, named object-group of hosts) gets the exponential
// "indiscriminate subnet" penalty in combineRisk() below, on top of its normal
// score. The distinction: a subnet permits anyone who lands an address in that
// range, intentionally or not (DHCP reassignment, a new VM, a compromised
// neighbor) — an object-group is a deliberately curated, documented list of
// hosts, and stays low-risk even when large. Only services where over-broad
// access is itself the governance concern (interactive remote access, file
// transfer, data stores, infrastructure control planes, and ports with no
// legitimate use that are common C2/backdoor signatures) are flagged eligible.
const SERVICE_RISK_TABLE = {
  // File transfer / exfiltration
  'tcp/21': { name: 'FTP', score: 55, note: 'Clear-text file transfer / exfil path', subnetPenaltyEligible: true },
  'tcp/20': { name: 'FTP-DATA', score: 55, note: 'Clear-text file transfer / exfil path', subnetPenaltyEligible: true },
  'udp/69': { name: 'TFTP', score: 55, note: 'Unauthenticated file transfer', subnetPenaltyEligible: true },
  'tcp/22': { name: 'SSH', score: 50, note: 'Remote shell / tunneling / SCP-SFTP exfil — encrypted, so it can smuggle arbitrary protocols past inspection', subnetPenaltyEligible: true },
  'tcp/23': { name: 'Telnet', score: 60, note: 'Clear-text remote shell — credentials and session content are visible to anyone on-path, even though that also makes it detectable by passive monitoring', subnetPenaltyEligible: true },
  'tcp/445': { name: 'SMB', score: 55, note: 'File share / lateral movement / worm vector', subnetPenaltyEligible: true },
  'tcp/139': { name: 'NetBIOS-SSN', score: 50, note: 'Legacy file share / lateral movement', subnetPenaltyEligible: true },
  'udp/137': { name: 'NetBIOS-NS', score: 35, note: 'NetBIOS name service' },
  'udp/138': { name: 'NetBIOS-DGM', score: 35, note: 'NetBIOS datagram service' },
  'tcp/3389': { name: 'RDP', score: 50, note: 'Remote desktop / common ransomware entry vector', subnetPenaltyEligible: true },
  'tcp/5900': { name: 'VNC', score: 45, note: 'Remote desktop' },
  'tcp/135': { name: 'MS-RPC', score: 45, note: 'Windows RPC endpoint mapper' },
  'tcp/1433': { name: 'MS-SQL', score: 45, note: 'Database theft; dangerous features (e.g. xp_cmdshell) can yield OS execution', subnetPenaltyEligible: true },
  'tcp/3306': { name: 'MySQL', score: 40, note: 'Database access / theft', subnetPenaltyEligible: true },
  'tcp/5432': { name: 'PostgreSQL', score: 40, note: 'Database access / theft', subnetPenaltyEligible: true },
  'tcp/6379': { name: 'Redis', score: 55, note: 'No auth by default in many deployments — remote unauthenticated access enables data theft, ransomware, or RCE via Lua scripting', subnetPenaltyEligible: true },
  'tcp/9200': { name: 'Elasticsearch', score: 50, note: 'REST API often exposed without auth by default; scripting engines have yielded RCE in the wild', subnetPenaltyEligible: true },
  'tcp/9300': { name: 'Elasticsearch', score: 50, note: 'Node-to-node transport port; same exposure concern as 9200', subnetPenaltyEligible: true },
  'tcp/27017': { name: 'MongoDB', score: 50, note: 'Historically shipped with no auth by default; subject of mass internet-wide data-theft/ransomware campaigns when exposed', subnetPenaltyEligible: true },
  'tcp/2375': { name: 'Docker API (no TLS)', score: 65, note: 'Unauthenticated — equivalent to root on the host; trivially used to mount the host filesystem or launch privileged containers', subnetPenaltyEligible: true },
  'tcp/2376': { name: 'Docker API (TLS)', score: 30, note: 'Still full host/container control if a client cert is compromised, but not open to anyone who reaches the port', subnetPenaltyEligible: true },
  'tcp/6443': { name: 'Kubernetes API', score: 55, note: 'Cluster control-plane; misconfigured RBAC/anonymous-auth exposure yields full cluster compromise', subnetPenaltyEligible: true },
  'tcp/10250': { name: 'Kubelet API', score: 55, note: 'Unauthenticated access allows arbitrary command execution inside pods on the node', subnetPenaltyEligible: true },
  'tcp/8000': { name: 'Alt web/admin', score: 30, note: 'Frequently fronts an unauthenticated management interface (CI servers, dashboards, dev consoles) rather than production web traffic', subnetPenaltyEligible: true },
  'tcp/8080': { name: 'Alt web/admin', score: 30, note: 'Frequently fronts an unauthenticated management interface (CI servers, dashboards, dev consoles) rather than production web traffic', subnetPenaltyEligible: true },
  'tcp/8443': { name: 'Alt web/admin', score: 30, note: 'Frequently fronts an unauthenticated management interface (CI servers, dashboards, dev consoles) rather than production web traffic', subnetPenaltyEligible: true },
  'tcp/11211': { name: 'Memcached', score: 45, note: 'Unauthenticated by design; used for both data exposure and massive DDoS reflection/amplification', subnetPenaltyEligible: true },
  'udp/11211': { name: 'Memcached', score: 45, note: 'Unauthenticated by design; used for both data exposure and massive DDoS reflection/amplification', subnetPenaltyEligible: true },
  'udp/161': { name: 'SNMP', score: 40, note: 'Default/weak community strings ("public"/"private") allow info disclosure or, with write access, device reconfiguration', subnetPenaltyEligible: true },
  'udp/162': { name: 'SNMP-trap', score: 40, note: 'Default/weak community strings ("public"/"private") allow info disclosure or, with write access, device reconfiguration', subnetPenaltyEligible: true },
  'tcp/25': { name: 'SMTP', score: 25, note: 'Mail relay - potential exfil/spam vector' },
  'tcp/53': { name: 'DNS-TCP', score: 25, note: 'DNS tunneling potential' },
  'udp/53': { name: 'DNS', score: 20, note: 'DNS tunneling potential' },
  'tcp/6667': { name: 'IRC', score: 40, note: 'Common C2 channel' },
  'tcp/4444': { name: 'Metasploit-default', score: 60, note: 'Common malware/C2 default port' },
  'tcp/443': { name: 'HTTPS', score: 10, note: 'Encrypted - low visibility but broadly expected' },
  'tcp/80': { name: 'HTTP', score: 10, note: 'Web traffic' },

  // Legacy / unnecessary services — essentially no legitimate modern use, and their
  // obscurity makes them a common choice for hiding C2, malware, or reverse-shell traffic.
  'tcp/1': { name: 'tcpmux', score: 40, note: 'Legacy multiplexer, no legitimate modern use — an unusual port choice is itself a signal something is being disguised', subnetPenaltyEligible: true },
  'udp/1': { name: 'tcpmux', score: 40, note: 'Legacy multiplexer, no legitimate modern use — an unusual port choice is itself a signal something is being disguised', subnetPenaltyEligible: true },
  'tcp/7': { name: 'echo', score: 40, note: 'No legitimate modern use; UDP echo is a known reflection/amplification vector', subnetPenaltyEligible: true },
  'udp/7': { name: 'echo', score: 40, note: 'No legitimate modern use; UDP echo is a known reflection/amplification vector', subnetPenaltyEligible: true },
  'tcp/9': { name: 'discard', score: 35, note: 'No legitimate modern use; sometimes abused for connectivity testing or as a DoS sink', subnetPenaltyEligible: true },
  'udp/9': { name: 'discard', score: 35, note: 'No legitimate modern use; sometimes abused for connectivity testing or as a DoS sink', subnetPenaltyEligible: true },
  'tcp/11': { name: 'systat', score: 40, note: 'Exposes running-process/user info; legacy, no legitimate modern use', subnetPenaltyEligible: true },
  'tcp/13': { name: 'daytime', score: 35, note: 'Legacy time service; UDP variant usable for reflection/amplification', subnetPenaltyEligible: true },
  'udp/13': { name: 'daytime', score: 35, note: 'Legacy time service; UDP variant usable for reflection/amplification', subnetPenaltyEligible: true },
  'tcp/15': { name: 'netstat', score: 40, note: 'Exposes network-connection info; legacy, no legitimate modern use', subnetPenaltyEligible: true },
  'tcp/19': { name: 'chargen', score: 45, note: 'Classic DDoS amplification vector (chargen/echo pairing); no legitimate modern use', subnetPenaltyEligible: true },
  'udp/19': { name: 'chargen', score: 45, note: 'Classic DDoS amplification vector (chargen/echo pairing); no legitimate modern use', subnetPenaltyEligible: true },
  'tcp/79': { name: 'finger', score: 45, note: 'User/account enumeration; historically exploited (Morris worm), useful for recon', subnetPenaltyEligible: true },
  'udp/67': { name: 'bootp', score: 30, note: 'Legacy DHCP precursor; can enable address spoofing / rogue-server MITM if not tightly scoped', subnetPenaltyEligible: true },
  'udp/177': { name: 'XDMCP', score: 40, note: 'Remote X display manager control; can allow graphical session hijack, minimal legitimate exposure need', subnetPenaltyEligible: true },
  'tcp/512': { name: 'rexec', score: 55, note: 'Remote command execution with a cleartext password — functionally equivalent risk to telnet', subnetPenaltyEligible: true },
  'tcp/515': { name: 'lpr', score: 35, note: 'Legacy print protocol; history of spool-based buffer-overflow/injection vulnerabilities', subnetPenaltyEligible: true },
  'udp/517': { name: 'talk', score: 30, note: 'Legacy chat protocol, no legitimate modern use, reflection/amplification potential', subnetPenaltyEligible: true },
  'udp/518': { name: 'ntalk', score: 30, note: 'Legacy chat protocol, no legitimate modern use, reflection/amplification potential', subnetPenaltyEligible: true },
  'tcp/540': { name: 'uucp', score: 35, note: 'Legacy Unix-to-Unix copy protocol; historically exploitable, no legitimate modern use', subnetPenaltyEligible: true },
  'tcp/60001': { name: 'Cisco AUX (binary)', score: 45, note: 'Non-standard administrative port; presence usually indicates a misconfigured or backdoored device', subnetPenaltyEligible: true },
  'tcp/1900': { name: 'UPnP/SSDP', score: 40, note: 'Auto-discovery protocol not meant to cross network boundaries; well-known amplification vector and unauthenticated device-control risk', subnetPenaltyEligible: true },
  'udp/1900': { name: 'UPnP/SSDP', score: 40, note: 'Auto-discovery protocol not meant to cross network boundaries; well-known amplification vector and unauthenticated device-control risk', subnetPenaltyEligible: true },
  'tcp/5000': { name: 'UPnP/SSDP', score: 40, note: 'Auto-discovery protocol not meant to cross network boundaries; well-known amplification vector and unauthenticated device-control risk', subnetPenaltyEligible: true },
  'udp/5000': { name: 'UPnP/SSDP', score: 40, note: 'Auto-discovery protocol not meant to cross network boundaries; well-known amplification vector and unauthenticated device-control risk', subnetPenaltyEligible: true },
  'tcp/12345': { name: 'NetBus', score: 65, note: 'Default port for the NetBus backdoor/trojan — a permit rule here is itself a compromise indicator, not a legitimate service', subnetPenaltyEligible: true },
  'tcp/12346': { name: 'NetBus', score: 65, note: 'Default port for the NetBus backdoor/trojan — a permit rule here is itself a compromise indicator, not a legitimate service', subnetPenaltyEligible: true },
};

const PROTOCOL_WHOLE_RISK = {
  'ip': { name: 'IP (any protocol)', score: 70, note: 'All protocols permitted' },
  'gre': { name: 'GRE', score: 30, note: 'Tunneling protocol' },
  'esp': { name: 'ESP', score: 15, note: 'IPsec ESP - encrypted' },
  'ah': { name: 'AH', score: 15, note: 'IPsec AH' },
  'icmp': { name: 'ICMP', score: 35, note: 'Frequently permitted broadly and unmonitored — used for C2 and data exfil tunneled inside echo request/reply payloads' },
  '4': { name: 'IP-in-IP', score: 30, note: 'Tunnels arbitrary IP traffic, easily bypasses ACLs that only inspect the outer header' },
  'ipinip': { name: 'IP-in-IP', score: 30, note: 'Tunnels arbitrary IP traffic, easily bypasses ACLs that only inspect the outer header' },
  '41': { name: '6in4 (IPv6-in-IPv4)', score: 30, note: 'Tunnels arbitrary IPv6 traffic inside IPv4, easily bypasses ACLs that only inspect the outer header' },
};

const DEFAULT_SERVICE_RISK = 15; // baseline for an explicit, otherwise-unlisted single port
const ANY_PORT_SERVICE_RISK = 65; // protocol specified but no port restriction (e.g. "permit tcp host A host B")

function serviceKey(protocol, port) {
  return `${protocol}/${port}`;
}

// Look up risk for a single resolved (protocol, destPort) pair
function lookupServiceRisk(protocol, destPort) {
  if (!protocol) return { score: DEFAULT_SERVICE_RISK, name: 'unknown', note: '' };
  const p = protocol.toLowerCase();
  if (destPort) {
    const key = serviceKey(p, destPort);
    if (SERVICE_RISK_TABLE[key]) return SERVICE_RISK_TABLE[key];
    return { score: DEFAULT_SERVICE_RISK, name: `${p}/${destPort}`, note: 'Not in risky-service table' };
  }
  if (PROTOCOL_WHOLE_RISK[p]) return PROTOCOL_WHOLE_RISK[p];
  // protocol given, no port restriction at all (tcp/udp with no eq) => any port on that protocol
  if (p === 'tcp' || p === 'udp' || p === 'tcp-udp') {
    return { score: ANY_PORT_SERVICE_RISK, name: `${p} (any port)`, note: 'No port restriction on this protocol' };
  }
  return { score: DEFAULT_SERVICE_RISK, name: p, note: '' };
}

// --- Address scope classification ---
//
// Every endpoint (host/subnet/range/group/any) is reduced to a "breadth" score
// (0-100) derived from how many distinct addresses it covers, on a log2 scale:
// breadth = log2(addressCount) / 32 * 100. A /32 host is 0; a /24 is 25; a /16
// is 50; a /8 is 75; "any" (2^32 addresses) is 100. This is what lets any two
// endpoints of any kind be compared on one continuous, monotonic scale instead
// of a pile of hand-tuned per-combination buckets: broadening an endpoint can
// never produce a lower breadth than a narrower endpoint of the same kind, and
// a host object and a same-address "/32 subnet" object score identically.
//
// A resolved object-group's breadth is the *sum* of its members' address
// counts (so a 300-host group scores meaningfully broader than a 3-host
// group) rather than just the narrowest member, which the old bucket model
// couldn't distinguish.
const TOTAL_IPV4 = 4294967296; // 2^32

// A `negated: true` endpoint (PAN-OS negate-source/negate-destination, FortiOS
// srcaddr-negate) matches everything EXCEPT the listed addresses, so its true
// address-space breadth is the COMPLEMENT of what's listed. This is what makes a
// geofence rule score correctly: "source = NOT (US + friendly countries)" is a
// near-`any` source (the whole internet minus a handful of country ranges), not
// the small breadth of that friendly-country group — and "any new country is
// blocked" precisely because it falls in the complement. Scoring the listed set
// instead would drastically understate an allow, or misrepresent the deny.
function estimateAddressCount(resolvedEndpoint) {
  if (!resolvedEndpoint) return 1;
  const raw = estimateAddressCountRaw(resolvedEndpoint);
  if (resolvedEndpoint.negated) return Math.max(1, TOTAL_IPV4 - raw);
  return raw;
}

// IPv6 on the IPv4-calibrated breadth scale. The model counts addresses on a
// 2^32 ("any") scale, so an IPv6 prefix is mapped to an IPv4-equivalent prefix:
// /121-/128 by address count (p - 96: a /120 holds 256 addresses, like a /24);
// /64-/120 is one LAN (/24-equivalent); shorter prefixes widen one IPv4 bit per
// two IPv6 bits (/48 site ~ /16, /32 ~ /8, /16 and shorter = any). Monotonic:
// a shorter IPv6 prefix never scores narrower than a longer one.
function ipv6EquivalentPrefix(prefixLen) {
  if (prefixLen === null || prefixLen === undefined || !isFinite(prefixLen)) return null;
  if (prefixLen >= 121) return Math.min(32, prefixLen - 96);
  if (prefixLen >= 64) return 24;
  return Math.max(0, Math.round(prefixLen / 2 - 8));
}

// The prefix length on the IPv4 scale (IPv6 subnets mapped as above).
function endpointPrefixLen(resolvedEndpoint) {
  if (resolvedEndpoint.ipv6) return ipv6EquivalentPrefix(resolvedEndpoint.prefixLen);
  return resolvedEndpoint.prefixLen;
}

function ipv4ToNumber(addr) {
  const p = String(addr || '').split('.');
  if (p.length !== 4) return null;
  let v = 0;
  for (const part of p) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
    v = v * 256 + Number(part);
  }
  return v;
}

function ipv6ToBigInt(addr) {
  const s = String(addr || '').toLowerCase();
  if (!s.includes(':') || typeof BigInt !== 'function') return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 ? (halves[1] ? halves[1].split(':') : []) : null;
  let parts = head;
  if (tail) {
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    parts = head.concat(new Array(fill).fill('0'), tail);
  }
  if (parts.length !== 8) return null;
  let v = BigInt(0);
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    v = v * BigInt(65536) + BigInt(parseInt(part, 16));
  }
  return v;
}

// Real size of an address range (IPv4 exactly; IPv6 via the prefix mapping).
function rangeAddressCount(resolvedEndpoint) {
  const a4 = ipv4ToNumber(resolvedEndpoint.start), b4 = ipv4ToNumber(resolvedEndpoint.end);
  if (a4 !== null && b4 !== null) return Math.abs(b4 - a4) + 1;
  const a6 = ipv6ToBigInt(resolvedEndpoint.start), b6 = ipv6ToBigInt(resolvedEndpoint.end);
  if (a6 !== null && b6 !== null) {
    const diff = (b6 > a6 ? b6 - a6 : a6 - b6) + BigInt(1);
    const bits = diff.toString(2).length - 1; // floor(log2(size))
    const p4 = ipv6EquivalentPrefix(128 - bits);
    return Math.pow(2, 32 - p4);
  }
  return 256; // unparseable bounds: assume a /24-sized range (err high)
}

function estimateAddressCountRaw(resolvedEndpoint) {
  switch (resolvedEndpoint.kind) {
    case 'any':
      return TOTAL_IPV4;
    case 'host':
    case 'fqdn':
      return 1;
    case 'literal':
      // `assumeAny`: a reference the vendor could not resolve - err high.
      return resolvedEndpoint.assumeAny ? TOTAL_IPV4 : 1;
    case 'subnet': {
      const pfx = endpointPrefixLen(resolvedEndpoint);
      if (pfx === null || pfx === undefined) return 256; // unknown mask; assume a /24-ish default
      return Math.pow(2, 32 - pfx);
    }
    case 'range':
      return rangeAddressCount(resolvedEndpoint);
    case 'group': {
      // Sum of the group's UNIQUE leaf members (recursively): the same object
      // reached through two nested groups is counted once.
      const seen = new Set();
      let total = 0;
      const walk = (grp, depth) => {
        for (const mem of grp.members || []) {
          if (total >= TOTAL_IPV4) return;
          if (mem.kind === 'group' && !mem.negated && depth < 32) { walk(mem, depth + 1); continue; }
          if (mem.kind === 'any' && !mem.negated) { total = TOTAL_IPV4; return; }
          const key = [mem.kind, mem.address, mem.mask, mem.prefixLen, mem.start, mem.end, mem.name, !!mem.ipv6, !!mem.negated].join('|');
          if (seen.has(key)) continue;
          seen.add(key);
          total += estimateAddressCount(mem);
        }
      };
      walk(resolvedEndpoint, 0);
      return Math.min(TOTAL_IPV4, total) || 1;
    }
    default:
      return 1;
  }
}

function addressCountToBreadth(count) {
  if (count <= 1) return 0;
  return Math.max(0, Math.min(100, (Math.log2(count) / 32) * 100));
}

// scope: { kind: 'any'|'host'|'subnet'|'range'|'group-multi-host'|'unknown', prefixLen, breadth }
// `kind`/`prefixLen` describe the narrowest member (used for display labels);
// `breadth` reflects the full address-count-based exposure described above and
// is what actually drives computeExposureScore().
function classifyEndpointScope(resolvedEndpoint) {
  const breadth = addressCountToBreadth(estimateAddressCount(resolvedEndpoint));
  if (!resolvedEndpoint) return { kind: 'unknown', prefixLen: null, breadth: 0 };
  const negated = !!resolvedEndpoint.negated;
  let scope;
  if (resolvedEndpoint.kind === 'any') scope = { kind: 'any', prefixLen: 0, breadth };
  else if (resolvedEndpoint.kind === 'host') scope = { kind: 'host', prefixLen: 32, breadth };
  else if (resolvedEndpoint.kind === 'subnet') {
    scope = { kind: 'subnet', prefixLen: endpointPrefixLen(resolvedEndpoint), breadth };
    if (resolvedEndpoint.ipv6) { scope.ipv6 = true; scope.displayPrefix = resolvedEndpoint.prefixLen; }
  }
  else if (resolvedEndpoint.kind === 'range') scope = { kind: 'range', prefixLen: null, breadth };
  else if (resolvedEndpoint.kind === 'literal' && resolvedEndpoint.assumeAny) scope = { kind: 'unresolved', prefixLen: 0, breadth };
  else if (resolvedEndpoint.kind === 'fqdn' || resolvedEndpoint.kind === 'literal') scope = { kind: 'host', prefixLen: 32, breadth };
  else if (resolvedEndpoint.kind === 'group') {
    // worst case = broadest member (lowest prefixLen / any present), used only for the display label
    let worst = { kind: 'host', prefixLen: 32 };
    for (const mem of resolvedEndpoint.members) {
      const c = classifyEndpointScope(mem);
      if (c.kind === 'any') { worst = { kind: 'any', prefixLen: 0 }; break; }
      if (c.prefixLen !== null && (worst.prefixLen === null || c.prefixLen < worst.prefixLen)) worst = c;
    }
    const kind = worst.kind === 'host' && resolvedEndpoint.members.length > 1 ? 'group-multi-host' : worst.kind;
    scope = { kind, prefixLen: worst.prefixLen, breadth };
  } else scope = { kind: 'unknown', prefixLen: null, breadth: 0 };
  scope.negated = negated;
  return scope;
}

function maskToPrefixLen(mask) {
  const parts = mask.split('.').map(Number);
  if (parts.length !== 4 || parts.some(isNaN)) return null;
  let bits = 0;
  for (const p of parts) {
    bits += (p >>> 0).toString(2).split('1').length - 1;
  }
  return bits;
}

function scopeLabel(scope) {
  let base;
  if (scope.kind === 'any') base = 'any';
  else if (scope.kind === 'host') base = 'host';
  else if (scope.kind === 'subnet') base = scope.ipv6 ? `subnet6/${scope.displayPrefix}` : `subnet/${scope.prefixLen ?? '?'}`;
  else if (scope.kind === 'unresolved') base = 'unresolved';
  else if (scope.kind === 'group-multi-host') base = 'group';
  else if (scope.kind === 'range') base = 'range';
  else base = scope.kind;
  return scope.negated ? `not(${base})` : base;
}

// A raw CIDR subnet larger than /30 (more than 4 addresses) is "indiscriminate" --
// anyone who lands an address in that range gets access, whether authorized or
// not. An explicit object-group of the same size is "intentional" -- someone
// deliberately enumerated it, which is inherently lower-risk and easier to
// justify/document in an access review. subnetPenaltyEligible services (see
// SERVICE_RISK_TABLE above) get an exponential penalty for the subnet case that
// a same-size group never receives, applied in combineRisk() below.
const SUBNET_PENALTY_FREE_HOST_BITS = 2; // /30 and tighter (<=4 addresses) are exempt

function subnetPenaltyFor(scope, eligible) {
  // A negated endpoint is the COMPLEMENT of a listed set, not a raw
  // indiscriminate subnet, so the exponential subnet penalty never applies.
  if (!eligible || scope.kind !== 'subnet' || scope.negated) return 0;
  const pfx = scope.prefixLen;
  if (pfx === null || pfx === undefined) return 0;
  const hostBits = 32 - pfx;
  if (hostBits <= SUBNET_PENALTY_FREE_HOST_BITS) return 0;
  return Math.pow(2, hostBits);
}

// When the subnet-penalty applies to a side, that side's ordinary breadth
// contribution is excluded from the blend below so its size isn't counted
// twice (once gently via breadth, once steeply via the penalty).
function effectiveBreadth(scope, eligible) {
  if (scope.negated) return scope.breadth; // complement set: keep its (near-any) breadth, no subnet double-count
  if (eligible && scope.kind === 'subnet') {
    const pfx = scope.prefixLen;
    if (pfx !== null && pfx !== undefined && (32 - pfx) > SUBNET_PENALTY_FREE_HOST_BITS) return 0;
  }
  return scope.breadth;
}

// --- Zone-trust classes & rule direction (DESIGN.md §3) ---
//
// Each vendor reduces an interface/zone to a normalized 0-100 trust ordinal
// (higher = more trusted): ASA's native security-level, FortiOS's
// default-route/role-derived level, etc. trustClassFromLevel() buckets that
// into the three governance classes the direction model and the (upcoming)
// policy-standards layer share. Only the `internet` class actually drives
// direction; the dmz/internal split matters for policy standards.
function trustClassFromLevel(level) {
  if (level === null || level === undefined) return 'unknown';
  if (level <= 15) return 'internet';   // wan / outside / default-route egress
  if (level >= 60) return 'internal';   // lan / inside / untagged-internal
  return 'dmz';
}

// Direction of a rule from its source/destination zone classes, honoring the
// firewall role. On an `internal` (segmentation) firewall there is no internet
// edge, so everything is treated as `internal` (symmetric blend, broad-outbound
// penalized). On an `internet-facing` firewall, a rule whose destination is the
// internet is `egress` (outbound-to-internet is the expected baseline — scored
// on source breadth, not the expected-broad destination); a rule sourced from
// the internet is `ingress` (the dangerous direction, scored as before).
function ruleDirection(srcClass, dstClass, role) {
  if (role === 'internal') return 'internal';
  if (dstClass === 'internet' && srcClass !== 'internet') return 'egress';
  if (srcClass === 'internet') return 'ingress';
  return 'internal';
}

// Exposure score from src/dst breadth. The broader side dominates (weight
// 0.75) but the narrower side still contributes (weight 0.25), so "any" on
// one side alone doesn't automatically saturate to the same score as "any on
// both sides" -- any<->any is still the worst case, any<->host is worse than
// host<->host but distinctly less than any<->any, etc. This is a single
// continuous formula covering every src/dst kind pairing, replacing the old
// per-combination bucket tables (which had a monotonicity bug where a /24
// destination could score *below* a single-host destination).
//
// `direction` (DESIGN.md §3) makes egress special: on an internet-facing
// firewall a broad/`any` DESTINATION on an outbound rule is the expected
// baseline (reaching the internet is the box's job), so egress exposure is
// driven by how broad the SOURCE is, not the destination. The unrestricted-
// ports risk of a "service any" egress rule is carried by the service score in
// combineRisk(), so egress does NOT also take the any-port breadth bump (that
// would double-count). ingress/internal keep the original symmetric blend.
const BREADTH_WEIGHT_MAJOR = 0.75;
const BREADTH_WEIGHT_MINOR = 0.25;
const ANY_PORT_BREADTH_BUMP = 15;
// Egress exposure weight on source breadth, ranging from EGRESS_MIN (narrow
// destination) to EGRESS_MIN+EGRESS_SPAN (broad/any destination). Capped at 0.5
// so egress exposure tops out at 50 and the SERVICE score dominates the
// combined result — for outbound rules, *what* may leave matters more than how
// many hosts may initiate it.
const EGRESS_SRC_WEIGHT_MIN = 0.25;
const EGRESS_SRC_WEIGHT_SPAN = 0.25;

function computeExposureScore(srcScope, dstScope, isAnyPort, subnetPenaltyEligible, direction) {
  const srcBreadth = effectiveBreadth(srcScope, subnetPenaltyEligible);
  const dstBreadth = effectiveBreadth(dstScope, subnetPenaltyEligible);
  let score, label;
  if (direction === 'egress') {
    // Outbound to the internet. A broad/any DESTINATION is the expected baseline
    // (reaching the internet is the box's job) and is NOT penalized — but a
    // NARROW destination is genuine least-privilege (e.g. egress restricted to
    // named resolvers) and reduces risk. Source breadth (how many internal
    // hosts may egress) is the primary exposure axis; the any-port bump is
    // skipped because the service score already carries the "what may leave"
    // risk in combineRisk().
    const srcWeight = EGRESS_SRC_WEIGHT_MIN + EGRESS_SRC_WEIGHT_SPAN * (dstBreadth / 100);
    score = srcBreadth * srcWeight;
    label = `${scopeLabel(srcScope)} → ${scopeLabel(dstScope)} (egress)`;
  } else {
    const hi = Math.max(srcBreadth, dstBreadth);
    const lo = Math.min(srcBreadth, dstBreadth);
    score = hi * BREADTH_WEIGHT_MAJOR + lo * BREADTH_WEIGHT_MINOR;
    if (isAnyPort) score = Math.min(100, score + ANY_PORT_BREADTH_BUMP);
    label = `${scopeLabel(srcScope)} ↔ ${scopeLabel(dstScope)}`;
  }
  score = Math.round(Math.min(100, score));
  return { score, label, direction: direction || 'internal' };
}

// Combine exposure + service risk via a "noisy-OR": combined = e + s - e*s/100.
// Two properties fall out of this that a flat max()+threshold-bonus can't give:
//  - At zero exposure (host<->host), combined reduces to exactly the service's
//    own table score -- a host-to-host SSH rule lands at SSH's score (50,
//    Medium) because that's SSH's inherent risk, not because of a special case.
//  - It's monotonic and cliff-free by construction: increasing exposure *or*
//    service score can never decrease the combined score, so narrowing scope
//    (subnet -> group -> host) always moves the number, at every step, for
//    every protocol -- not just above some threshold.
// On top of that, subnetPenaltyEligible services add an explicit, separately
// auditable penalty for raw-subnet sides larger than /30 (see subnetPenaltyFor
// above) -- e.g. "SSH host-to-/27 = 50 (SSH's own score) + 32 (2^5, the /27's
// indiscriminate-subnet penalty) = 82".
function combineRisk(exposureScore, serviceScore, srcScope, dstScope, subnetPenaltyEligible) {
  const noisyOr = exposureScore + serviceScore - (exposureScore * serviceScore) / 100;
  const penalty = subnetPenaltyFor(srcScope, subnetPenaltyEligible) + subnetPenaltyFor(dstScope, subnetPenaltyEligible);
  const combined = Math.round(Math.min(100, noisyOr + penalty));
  return { combined, subnetPenaltyApplied: penalty > 0, subnetPenalty: penalty };
}

function riskBand(score) {
  if (score >= 80) return { label: 'Critical', color: '#ef4444' };
  if (score >= 60) return { label: 'High', color: '#f97316' };
  if (score >= 35) return { label: 'Medium', color: '#eab308' };
  if (score >= 1) return { label: 'Low', color: '#22c55e' };
  return { label: 'None', color: '#4b5563' };
}

// ============================================================
// Buyback / hardening credit (DESIGN.md §4)
// ============================================================
// A broad permit is less risky when the rulebase first carves the dangerous
// slices out of it. When a preceding, enabled, matching DENY blocks a high-risk
// port (or a threat-geo destination) that a broad permit would otherwise allow,
// the permit earns "buyback" credit that reduces its in-context score. This is
// rulebase-level *matching* (needs the whole ordered list) whose result lands on
// the individual broad rule. Shadow analysis is deliberately out of scope — we
// credit that a matching block exists and precedes the permit; we do NOT verify
// it isn't itself shadowed by an earlier broader permit (that's a policy-analysis
// tool's job). The per-port weights are the real-world value of blocking the
// port at an edge, NOT the raw service-risk score (obsolete ports whose inherent
// score overstates present-day relevance are discounted). Tunable, like the
// subnet-penalty set.
const BUYBACK_CREDIT = {
  // Tier 1 — top-value edge blocks
  'tcp/445': 5,                 // SMB
  'tcp/2375': 4,                // Docker API (no TLS) — root on the host
  'tcp/12345': 4, 'tcp/12346': 4, // NetBus backdoor
  'tcp/21': 4, 'tcp/20': 4,     // FTP / FTP-DATA
  'tcp/22': 3,                  // SSH
  'tcp/3389': 3,                // RDP
  'udp/69': 3,                  // TFTP
  'tcp/23': 2,                  // Telnet
  // Tier 2 — mid value (1 each)
  'tcp/139': 1,                 // NetBIOS-SSN
  'tcp/512': 1,                 // rexec
  'tcp/1433': 1, 'tcp/3306': 1, 'tcp/5432': 1, // MS-SQL / MySQL / PostgreSQL
  'tcp/6379': 1, 'tcp/27017': 1, 'tcp/9200': 1, 'tcp/9300': 1, // Redis / Mongo / Elastic
  'tcp/6443': 1, 'tcp/10250': 1, // k8s API / kubelet
  'tcp/5900': 1,                // VNC
  'udp/161': 1, 'udp/162': 1,   // SNMP
  // Tier 3 — obsolete/recon (0.25 each; subtotal rounded UP to next integer)
  'tcp/1': 0.25, 'udp/1': 0.25, 'tcp/7': 0.25, 'udp/7': 0.25, 'tcp/9': 0.25, 'udp/9': 0.25,
  'tcp/11': 0.25, 'tcp/13': 0.25, 'udp/13': 0.25, 'tcp/15': 0.25, 'tcp/19': 0.25, 'udp/19': 0.25,
  'tcp/79': 0.25, 'udp/67': 0.25, 'udp/177': 0.25, 'tcp/515': 0.25, 'udp/517': 0.25, 'udp/518': 0.25,
  'tcp/540': 0.25, 'tcp/60001': 0.25, 'tcp/1900': 0.25, 'udp/1900': 0.25, 'tcp/5000': 0.25, 'udp/5000': 0.25,
};
const BUYBACK_GEO_PER = 6;   // credit per distinct threat-geo destination a matching deny blocks
const BUYBACK_GEO_CAP = 18;  // max total geo credit

// Geofence buyback: a preceding enabled deny whose source/destination is
// NEGATED (an allow-list — "deny everything that is NOT these countries") has
// already carved the hostile majority of that axis away before a later broad
// permit. That permit is far less exposed than its `any` suggests. This is the
// negated-allow-list analogue of the threat-geo buyback above: instead of a
// deny naming the bad destinations, the deny names the *good* ones and negates.
// Moderate + capped (respects the exposure floor in applyBuyback), tunable.
const BUYBACK_GEOFENCE_PER = 8;   // credit per geofence deny carving an axis the permit is broad on
const BUYBACK_GEOFENCE_CAP = 16;  // max total geofence credit

// Recognize a threat-geo destination (blocked country ranges). Matches
// geography-type objects (address 'geo:CN'/'geo:RU'/'geo:KP') and threat-named
// groups/objects (RUSSIA/CHINA/KOREA/PROHIBITED/blocked-countries), recursively
// through groups.
function isThreatGeoEndpoint(resolved) {
  if (!resolved) return false;
  const addr = resolved.address || '';
  if (/^geo:(cn|ru|kp)/i.test(addr)) return true;
  const nm = (resolved.name || '') + ' ' + addr;
  if (/russia|china|korea|prohibit|blocked[-_ ]?countr/i.test(nm)) return true;
  if (resolved.kind === 'group' && Array.isArray(resolved.members)) {
    return resolved.members.some(isThreatGeoEndpoint);
  }
  return false;
}

function buybackKeyForCombo(combo) {
  if (!combo || !combo.protocol || combo.destPort == null) return null;
  return `${combo.protocol.toLowerCase()}/${combo.destPort}`;
}

// "Unrestricted" for policy/buyback purposes means the rule permits ALL ports on
// TCP/UDP, or ALL protocols (bare IP) — i.e. the high-risk ports are genuinely
// in scope. A portless protocol like ICMP/GRE having a null port does NOT make a
// rule unrestricted (a rule permitting HTTP+HTTPS+ICMP is not "any service").
function servicesAreUnrestricted(services) {
  return (services || []).some(c => {
    const p = (c.protocol || '').toLowerCase();
    if (p === 'ip') return true;
    if ((p === 'tcp' || p === 'udp' || p === 'tcp-udp') && c.destPort == null) return true;
    return false;
  });
}

// --- matching primitives (loose, intentionally not a full path/shadow sim) ---
function intfSetOverlap(a, b) {
  if (!a || !a.length || a.includes('any')) return true;   // wildcard side
  if (!b || !b.length || b.includes('any')) return true;
  return a.some(x => b.includes(x));
}
function endpointNamesOf(r) {
  if (!r) return [];
  if (r.kind === 'group' && Array.isArray(r.members)) {
    return r.members.map(m => m && m.name).filter(Boolean);
  }
  return r.name ? [r.name] : [];
}
// Do two resolved endpoints plausibly overlap? 'any' overlaps anything; else a
// shared object/group-member name counts. (CIDR overlap is intentionally not
// computed here — see the no-shadow-analysis note above.)
function endpointsOverlap(a, b) {
  if (!a || !b) return false;
  if (a.kind === 'any' || b.kind === 'any') return true;
  const an = endpointNamesOf(a), bn = endpointNamesOf(b);
  return an.some(x => bn.includes(x));
}
// Does deny's destination COVER the permit's destination (so the deny carves a
// port cleanly out of the whole permit, not just a slice)? For a permit to
// `any`, only a deny to `any` covers it.
function destCovers(denyDst, permitDst) {
  if (denyDst && denyDst.kind === 'any') return true;
  if (permitDst && permitDst.kind === 'any') return false; // deny is a subset of any
  return endpointsOverlap(denyDst, permitDst);
}

// records: [{ index, action, enabled, srcintf, dstintf, srcResolved, dstResolved,
//             services, isAnyPort, isAnyDest, isAnySource, srcNegated, dstNegated }]
// for the whole rulebase. Returns the buyback for ONE permit record.
function computeRuleBuyback(permit, records) {
  const blocked = new Map(); // buyback key -> points (dedup across denies)
  const geoNames = new Set();
  const geofenceNames = new Set();

  for (const d of records) {
    if (d === permit) continue;
    if (d.action !== 'deny' || !d.enabled) continue;
    if (d.index >= permit.index) continue;               // must be blocked FIRST
    if (!intfSetOverlap(d.srcintf, permit.srcintf)) continue;
    if (!intfSetOverlap(d.dstintf, permit.dstintf)) continue;

    // Geofence buyback: a negated (allow-list) deny carves the hostile majority
    // of an axis away first. Credit a later permit that is BROAD on that same
    // axis (so the geofence is what's actually constraining it). Independent of
    // the src-overlap / port / dest-cover checks the other credits require,
    // because a source geofence restricts by source regardless of destination.
    if (d.srcNegated && permit.isAnySource) {
      geofenceNames.add('src:' + ((d.srcResolved && d.srcResolved.name) || 'source-allow-list'));
    }
    if (d.dstNegated && permit.isAnyDest) {
      geofenceNames.add('dst:' + ((d.dstResolved && d.dstResolved.name) || 'dest-allow-list'));
    }

    if (!endpointsOverlap(d.srcResolved, permit.srcResolved)) continue;

    // Port buyback: only meaningful if the permit actually allows a broad port
    // range (so the high-risk ports are within its scope), and the deny covers
    // the permit's destination.
    if (permit.isAnyPort && destCovers(d.dstResolved, permit.dstResolved)) {
      for (const combo of d.services) {
        const key = buybackKeyForCombo(combo);
        if (key && BUYBACK_CREDIT[key] != null) blocked.set(key, BUYBACK_CREDIT[key]);
      }
    }
    // Geo buyback: the deny carves a threat-geo slice out of a broad-destination
    // permit.
    if (permit.isAnyDest && isThreatGeoEndpoint(d.dstResolved)) {
      const label = (d.dstResolved && d.dstResolved.name) || 'threat-geo';
      geoNames.add(label);
    }
  }

  // Sum port credits: integers directly, tier-3 (fractional) subtotal ceil'd.
  let intSum = 0, fracSum = 0;
  const blockedPorts = [];
  for (const [key, pts] of blocked) {
    if (pts >= 1) intSum += pts; else fracSum += pts;
    blockedPorts.push({ key, points: pts });
  }
  const portCredit = intSum + Math.ceil(fracSum);
  const geoCredit = Math.min(BUYBACK_GEO_CAP, geoNames.size * BUYBACK_GEO_PER);
  const geofenceCredit = Math.min(BUYBACK_GEOFENCE_CAP, geofenceNames.size * BUYBACK_GEOFENCE_PER);

  return {
    credit: portCredit + geoCredit + geofenceCredit,
    portCredit,
    geoCredit,
    geofenceCredit,
    blockedPorts,
    blockedGeo: Array.from(geoNames),
    blockedGeofence: Array.from(geofenceNames),
  };
}

// Apply a buyback to an already-scored permit: the credit reduces the score,
// floored at the exposure score (buyback removes SERVICE/geo risk, never the
// inherent source-exposure of the rule).
function applyBuyback(scored, buyback) {
  const floor = scored.exposure ? scored.exposure.score : 0;
  const inContext = Math.max(floor, scored.score - buyback.credit);
  return {
    inherentScore: scored.score,
    inContextScore: inContext,
    inContextBand: riskBand(inContext),
    buyback,
  };
}
