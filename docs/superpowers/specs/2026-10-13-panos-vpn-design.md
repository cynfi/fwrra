# PAN-OS VPN tunnels (site-to-site IPsec + GlobalProtect) — design

Status: design approved in conversation 2026-10-13; spec awaiting review.

## Goal
For Palo Alto PAN-OS, enumerate VPN tunnels for audit evidence in the existing
VPN tab: every **site-to-site IPsec tunnel** (IKE gateway, crypto profiles,
proxy-IDs / routed remote networks, tunnel zone, the security rules that govern
it) and every **GlobalProtect** gateway (client configs, IP pools, split
tunneling, tunnel zone, governing rules). Weak or risky crypto and tunnel
configuration is surfaced as **findings** (factual, not scored).

Priority: site-to-site first (in production use today, can be validated against
real configs); GlobalProtect second (not in use today; coded from the documented
schema).

## Decisions taken
- **Crypto weakness = findings only (option 1).** No new score, no change to
  `shared/risk.js`; findings are visible regardless of the risk toggle. Only the
  scored security rules (reused) are affected by the toggle.
- **No full XML sample is required.** Both the `set` format and the XML export
  are supported, coded against PAN-OS's documented config schema; the parser is
  tolerant of missing/unknown elements. Validation later against a *sanitized
  excerpt* (only `network ike`, `network tunnel`, `network interface tunnel`,
  `global-protect`, and the zones/routes they reference; pre-shared keys,
  certificates and password hashes removed). The full config is never needed.
- **Secrets are never read or stored.** Pre-shared keys, certificate bodies and
  GlobalProtect secrets are not copied into the parsed config — only *which*
  authentication method is used.

## Non-goals
NAT; IPv6 proxy-IDs (`proxy-id-v6`) beyond listing; tunnel-monitor profiles;
LSVPN / satellite; Large Scale VPN; certificate validity checks; GlobalProtect
HIP profiles, agent settings and portal app config (portals are listed only);
Panorama template stacks beyond tolerating their `set` prefixes; FortiOS and ASA
are unchanged.

## 1. Parsing — `source/vendors/panos/vpn-parser.js` (new)
Loaded by `build.js` into the PAN-OS vendor IIFE after `parser.js` (existing
optional-file mechanism). Two entry points, called at the end of the existing
parsers so the XML document is parsed once:

- `parsePanOSVpnSet(lines, config)` — from `parsePanOSSetConfig`.
- `parsePanOSVpnXml(doc, config)` — from `parsePanOSXmlConfig`.

Both return the same object, merged into `config` as `config.vpn`:

```
config.vpn = {
  ikeCryptoProfiles:   { [name]: { name, encryption:[], hash:[], dhGroup:[], lifetime:{value,unit}|null } },
  ipsecCryptoProfiles: { [name]: { name, espEncryption:[], espAuthentication:[], dhGroup:string|null, lifetime:{value,unit}|null, protocol:'esp'|'ah' } },
  ikeGateways:  { [name]: { name, version:'ikev1'|'ikev2'|'ikev2-preferred'|null,
                            exchangeMode:'main'|'aggressive'|'auto'|null,
                            ikeCryptoProfile:{ ikev1:string|null, ikev2:string|null },
                            authType:'pre-shared-key'|'certificate'|null,
                            peer:{ kind:'ip'|'dynamic'|'fqdn', value:string|null },
                            local:{ interface:string|null, ip:string|null },
                            natTraversal:bool, passiveMode:bool, dpd:bool|null, disabled:bool } },
  ipsecTunnels: { [name]: { name, tunnelInterface:string|null, ikeGateways:[], ipsecCryptoProfile:string|null,
                            proxyIds:[{ name, local, remote, protocol }], disabled:bool } },
  tunnelInterfaces: { [name]: { name, ip:string|null, zone:string|null } },
  tunnelRoutes: [ { name, dest, iface } ],          // static routes whose interface is tunnel.*
  gpGateways:  { [name]: { name, tunnelInterface:string|null, local:{interface,ip}, authProfiles:[],
                           configs:[{ name, sourceUsers:[], os:[], ipPools:[], accessRoutes:[], excludeRoutes:[] }] } },
  gpPortals:   { [name]: { name, authProfiles:[], gateways:[] } },
}
```

Grammar handled (keywords located anywhere in the token list, so vsys /
template prefixes are tolerated):

| Object | `set` format | XML path |
|---|---|---|
| IKE crypto profile | `network ike crypto-profiles ike-crypto-profiles <n> encryption\|hash\|dh-group [..]`, `lifetime <unit> <v>` | `network/ike/crypto-profiles/ike-crypto-profiles/entry` |
| IPsec crypto profile | `network ike crypto-profiles ipsec-crypto-profiles <n> esp encryption\|authentication [..]`, `dh-group <g>`, `lifetime <unit> <v>` | `.../ipsec-crypto-profiles/entry` (`esp/encryption`, `esp/authentication`, `dh-group`, `lifetime`) |
| IKE gateway | `network ike gateway <n> protocol version <v>`, `protocol ikev1 exchange-mode <m>`, `protocol ikev1\|ikev2 ike-crypto-profile <p>`, `protocol ikev1\|ikev2 dpd enable yes\|no`, `authentication pre-shared-key ...` / `authentication certificate ...`, `peer-address ip\|fqdn <v>` / `peer-address dynamic`, `local-address interface\|ip <v>`, `protocol-common nat-traversal enable yes`, `protocol-common passive-mode yes`, `disabled yes` | `network/ike/gateway/entry` |
| IPsec tunnel | `network tunnel ipsec <n> tunnel-interface <t>`, `auto-key ike-gateway <g>`, `auto-key ipsec-crypto-profile <p>`, `auto-key proxy-id <id> local\|remote <cidr>`, `auto-key proxy-id <id> protocol <p>`, `disabled yes` | `network/tunnel/ipsec/entry` (`auto-key/ike-gateway/entry`, `auto-key/proxy-id/entry`) |
| Tunnel interface | `network interface tunnel units <tunnel.N> ip [..]` | `network/interface/tunnel/units/entry` |
| Tunnel zone | existing `zone <z> network layer3 [..]` membership | existing `zone/entry/network/layer3` |
| Tunnel routes | existing virtual-router static routes, **plus** `network logical-router <lr> vrf <v> routing-table ip static-route <r> destination <d> interface <tunnel.N>` | `virtual-router` and `logical-router` `static-route/entry` |
| GP gateway | `global-protect global-protect-gateway <n> remote-user-tunnel <t>`, `remote-user-tunnel-configs <c> source-user\|os\|ip-pool [..]`, `... split-tunneling access-route\|exclude-access-route [..]`, `client-auth <a> authentication-profile <p>`, `local-address interface\|ip <v>` | `global-protect/global-protect-gateway/entry` |
| GP portal | `global-protect global-protect-portal <n> ...` (name, `client-auth ... authentication-profile`, `client-config configs ... gateways external list <g>`) | `global-protect/global-protect-portal/entry` |

Unknown/unmodelled elements are ignored, never fatal. The secret leaf elements
(`authentication/pre-shared-key/key`, certificate bodies) are never read.

**Built-in profiles.** A tunnel/gateway may reference the built-in `default`
IKE or IPsec profile, which some exports omit. If a referenced profile named
`default` is absent, the resolver uses PAN-OS's documented built-in values
(IKE: aes-128-cbc + 3des, sha1, group2, 8 h; IPsec: aes-128-cbc + 3des, sha1,
group2, 1 h) and marks it "built-in default (not in export)". Any other missing
profile is a dangling-reference finding. *(Values to be confirmed against a real
export during validation.)*

## 2. Resolution — `source/vendors/panos/vpn-resolve.js` (new)
`buildPanVpnInventory(config, options) -> Inventory | null`, registered as the
PAN-OS vendor's `buildInventory`. Returns `null` when the config has no IPsec
tunnels, IKE gateways or GlobalProtect gateways (no tab). Tab title:
`VPN tunnels`.

**Access rules (reused, not re-scored).** The resolver calls the vendor's own
`panBuildRuleset(config, options)` and selects rows whose `fromZones` or
`toZones` explicitly name the tunnel's zone. Rows are shallow-cloned with ids
offset from `100000` so expansion state never collides with the main table.
Rules using zone `any` also apply to tunnel traffic; they are not repeated per
tunnel — each tunnel states "N more rules use zone any and also apply" as an
info finding.

**Sections** (all existing Inventory section types; no `ui.js` change expected):

1. **Site-to-site IPsec tunnels** — `groups` section, `groupLabel: 'Tunnel'`,
   one collapsed group per tunnel (`+`/`−`, Expand all / Collapse all).
   - Summary chips: peer, IKE version, zone, `N networks`, `N warnings`
     (warn tone), `highest risk: S (Band)` (`risk: true`, hidden by toggle),
     `disabled` when the tunnel or its gateway is disabled.
   - Sub-sections: **Settings** (Setting | Value: IKE gateway, peer, local
     address, authentication type, IKE version, exchange mode, NAT-T, passive
     mode, DPD, IKE crypto profile + its encryption/hash/DH/lifetime, IPsec
     crypto profile + ESP encryption/authentication, PFS DH group, lifetime,
     tunnel interface, zone); **Networks** (Type | Local | Remote | Protocol —
     one row per proxy-ID, or `route` rows from tunnel routes when route-based;
     both when both exist); **Access rules** (`ruleRows`); **Findings**.
2. **GlobalProtect gateways** — `groups` section, `groupLabel: 'Gateway'`, one
   group per gateway.
   - Summary chips: zone, `N client configs`, total pool addresses, split
     tunneling state(s), warnings, highest risk (`risk: true`).
   - Sub-sections: **Settings** (tunnel interface, zone, local address,
     authentication profiles); **Client configs** (Config | Source users | OS |
     IP pools (address count) | Split tunneling | Access routes | Exclude
     routes); **Access rules** (`ruleRows`); **Findings**.
   - Split tunneling per client config: include routes present → `Enabled
     (include)`; only exclude routes → `Enabled (exclude)`; both → `Enabled
     (include + exclude)`; none → `Disabled` (full tunnel).
3. **IKE gateways** — flat table of every gateway with "Used by tunnels"
   (orphans visible).
4. **Crypto profiles** — flat table (Name | Type | Encryption | Integrity | DH /
   PFS | Lifetime | Used by | Issues).
5. **GlobalProtect portals** — flat table (Name | Auth profiles | Gateways),
   only when portals exist.
6. **Findings** — flat table of every finding from every tunnel/gateway plus
   global ones (Level | Subject | Finding), so one screenshot/CSV block holds
   all issues.

Empty sections are omitted.

## 3. Findings (factual; never scored; not hidden by the risk toggle)
Thresholds live in one table, `PANOS_VPN_CHECKS`, in `vpn-resolve.js`.

| Check | Level |
|---|---|
| IKE or ESP encryption DES, 3DES or NULL | warn |
| IKE hash / ESP authentication MD5 or SHA-1 | warn |
| ESP authentication `none` with a non-GCM cipher (no integrity) | warn |
| DH group 1, 2 or 5 (IKE or PFS) | warn |
| IPsec profile with no PFS (`dh-group no-pfs`) | warn |
| IKEv1 `exchange-mode aggressive` | warn |
| IKEv1 `exchange-mode auto` (may accept aggressive as responder) | info |
| IKEv1 in use (version `ikev1`) | info |
| IKE lifetime > 24 h | warn |
| IPsec lifetime > 8 h | warn |
| Pre-shared-key authentication | info |
| Dynamic peer address | info |
| Dynamic peer **and** pre-shared key | warn |
| Dead peer detection disabled | info |
| Proxy-ID with `any` / `0.0.0.0/0` on either side | info |
| Tunnel zone has no explicit security rules | info |
| Access rule from/to the tunnel zone with `any` on the other side | warn |
| Rules using zone `any` also apply (count) | info |
| GlobalProtect client config with source user `any` | warn |
| GlobalProtect split tunneling Disabled (full tunnel) | info |
| GlobalProtect pool overlaps another config's pool | warn |
| Reference to an undefined profile, gateway or interface | warn |
| Tunnel interface not in any zone | warn |
| Built-in `default` profile used (weak suite) | warn (plus the cipher findings it triggers) |
| Tunnel or IKE gateway disabled | info |

## 4. Vendor contract / docs
- `buildInventory` is already an optional hook; PAN-OS registers
  `buildPanVpnInventory`. No `ui.js` or `shared/` change is expected; if one
  turns out to be needed it is a contract addition and is called out.
- `CLAUDE.md` (repo layout, design decisions) and `README.md` updated. Version
  bumped on landing.

## 5. Testing
Fixtures `tests/fixtures/panos-vpn.set` and `tests/fixtures/panos-vpn.xml`,
expressing the **same** configuration in both formats:
- strong route-based tunnel (IKEv2, aes-256-gcm, sha256/none-with-GCM, group19/20,
  short lifetimes, certificate auth) with static routes over `tunnel.1`;
- weak policy-based tunnel (IKEv1 aggressive, 3des + sha1, group2, no-pfs,
  48 h IKE lifetime, PSK, dynamic peer) with two proxy-IDs;
- a tunnel referencing the built-in `default` profiles;
- a dangling crypto-profile reference and a tunnel interface with no zone;
- security rules from/to the tunnel zones (one with `any` on the far side) and
  one rule using zone `any`;
- one GlobalProtect gateway with two client configs (include routes; none =
  full tunnel; one with source-user `any`) and a portal.

Tests: `set` vs XML parity of `config.vpn`; secrets never present in the parsed
config; inventory sections, groups, summaries and each finding; access rules
equal the main table's scored rows for that zone; no VPN → no tab; CRLF input;
HTML in names escaped; risk toggle hides only the risk chips/score columns;
ASA and FortiOS unaffected (existing suite).

## 6. Risks / open items
- PAN-OS schema drift between versions (e.g. `logical-router` in 10.2+ with
  Advanced Routing). Mitigation: tolerant parsing and validation against a
  sanitized real excerpt. The existing default-route detection also ignores
  `logical-router`; noted, not changed here.
- Built-in `default` profile values are from documentation and must be confirmed.
- GlobalProtect cannot be validated against production until it is deployed.
