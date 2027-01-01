// The policy editor's warning for a country rule that would refuse private
// addresses (issue #1396). A private client address has no country and counts
// as an unknown location, so Geo blocking with Unknown location behavior set
// to Block refuses every private address that no allow entry covers. The
// warning names the private ranges no allow entry covers yet, so a newly
// forgotten subnet is visible before the policy is saved. It is computed from
// the form's own values and the address inventory; nothing is changed here.
import type { AddressInventory } from "./address-objects";

export type PrivateCountryNetworkInput = {
  allow_addresses?: { object_ids?: number[]; group_ids?: number[] };
  allow_cidrs?: string[];
  geo_mode?: string;
  unknown_country?: string;
};

type Prefix = { family: 4 | 6; base: bigint; bits: number };

// privateAddressRanges are the local networks that have no country, matching
// the refusal and the Live notice: RFC 1918, loopback and link-local unicast
// for IPv4, and the IPv6 unique local, loopback and link-local ranges. An
// IPv4-mapped IPv6 entry is read as its IPv4 prefix, so those forms are
// already covered.
export const privateAddressRanges = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "fc00::/7",
  "::1/128",
  "fe80::/10",
];

function maxBits(family: 4 | 6): number {
  return family === 4 ? 32 : 128;
}

function parseIPv4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function parseIPv6(text: string): bigint | null {
  let value = text;
  const lastColon = value.lastIndexOf(":");
  if (lastColon >= 0 && value.includes(".", lastColon)) {
    const tail = parseIPv4(value.slice(lastColon + 1));
    if (tail === null) return null;
    value =
      value.slice(0, lastColon + 1) +
      ((tail >> 16n) & 0xffffn).toString(16) +
      ":" +
      (tail & 0xffffn).toString(16);
  }
  const halves = value.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && head.length !== 8) return null;
  if (head.length + tail.length > 8) return null;
  const groups =
    halves.length === 2
      ? [
          ...head,
          ...Array<string>(8 - head.length - tail.length).fill("0"),
          ...tail,
        ]
      : head;
  let out = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    out = (out << 16n) | BigInt(parseInt(group, 16));
  }
  return out;
}

// parsePrefix reads one stored address or CIDR. An IPv4-mapped IPv6 prefix
// is read as the IPv4 prefix it addresses; anything malformed is ignored.
export function parsePrefix(raw: string): Prefix | null {
  const text = raw.trim().toLowerCase();
  if (!text) return null;
  const slash = text.indexOf("/");
  const address = slash < 0 ? text : text.slice(0, slash);
  const bitsText = slash < 0 ? "" : text.slice(slash + 1);
  const isV4 = !address.includes(":");
  const value = isV4 ? parseIPv4(address) : parseIPv6(address);
  if (value === null) return null;
  const family: 4 | 6 = isV4 ? 4 : 6;
  const width = maxBits(family);
  const bits =
    slash < 0
      ? width
      : /^\d{1,3}$/.test(bitsText)
        ? Number(bitsText)
        : Number.NaN;
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return null;
  if (!isV4 && value >> 32n === 0xffffn && bits >= 96) {
    const shift = BigInt(128 - bits);
    const mapped = (value >> shift) << shift;
    return { family: 4, base: mapped & 0xffffffffn, bits: bits - 96 };
  }
  const shift = BigInt(width - bits);
  return { family, base: (value >> shift) << shift, bits };
}

function contains(outer: Prefix, inner: Prefix): boolean {
  if (outer.family !== inner.family || outer.bits > inner.bits) return false;
  const shift = BigInt(maxBits(outer.family) - outer.bits);
  return inner.base >> shift === outer.base >> shift;
}

// covered reports whether the allow entries cover every address of target.
function covered(target: Prefix, entries: Prefix[], depth = 0): boolean {
  if (entries.some((entry) => contains(entry, target))) return true;
  const width = maxBits(target.family);
  if (target.bits >= width || depth >= width) return false;
  if (!entries.some((entry) => contains(target, entry))) return false;
  const half = target.bits + 1;
  const upper = target.base | (1n << BigInt(width - half));
  return (
    covered(
      { family: target.family, base: target.base, bits: half },
      entries,
      depth + 1,
    ) &&
    covered(
      { family: target.family, base: upper, bits: half },
      entries,
      depth + 1,
    )
  );
}

// allowEntryPrefixes expands the allow selection (CIDR list and selected
// objects or groups) into the prefixes it allows.
export function allowEntryPrefixes(
  network: PrivateCountryNetworkInput,
  inventory: AddressInventory,
): Prefix[] {
  const values = [...(network.allow_cidrs || [])];
  const ids = new Set<number>(network.allow_addresses?.object_ids || []);
  const groupIDs = new Set<number>(network.allow_addresses?.group_ids || []);
  for (const group of inventory.groups || [])
    if (groupIDs.has(group.id))
      for (const id of group.object_ids || []) ids.add(id);
  for (const object of inventory.objects || [])
    if (ids.has(object.id)) values.push(object.value);
  const prefixes: Prefix[] = [];
  for (const value of values) {
    const prefix = parsePrefix(value);
    if (prefix && !prefixes.some((seen) => samePrefix(seen, prefix)))
      prefixes.push(prefix);
  }
  return prefixes;
}

function samePrefix(left: Prefix, right: Prefix): boolean {
  return (
    left.family === right.family &&
    left.bits === right.bits &&
    left.base === right.base
  );
}

// uncoveredPrivateRanges lists the private ranges that no allow entry covers.
export function uncoveredPrivateRanges(
  network: PrivateCountryNetworkInput,
  inventory: AddressInventory,
): string[] {
  const entries = allowEntryPrefixes(network, inventory);
  return privateAddressRanges.filter((range) => {
    const prefix = parsePrefix(range);
    return prefix !== null && !covered(prefix, entries);
  });
}

// privateCountryRefusalWarning is the policy editor's warning text, or null
// when the policy would not refuse private addresses that no allow entry
// covers.
export function privateCountryRefusalWarning(
  network: PrivateCountryNetworkInput,
  inventory: AddressInventory,
): string | null {
  if ((network.geo_mode || "off") === "off") return null;
  if ((network.unknown_country || "allow") !== "block") return null;
  const missing = uncoveredPrivateRanges(network, inventory);
  if (!missing.length) return null;
  return `Private addresses have no country and count as an unknown location. With Unknown location behavior set to Block, devices on ${missing.join(", ")} are refused unless an allow entry covers them. Add your own network to Allow objects / groups or the CIDR allow list, or allow unknown locations.`;
}
