import { createHash } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { connect } from 'node:tls';
import { parse } from 'tldts';
import ipaddr from 'ipaddr.js';

const resolver = new Resolver({ timeout: 1800, tries: 2 });
const source =
  'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE/';
async function read(url, max) {
  const res = await fetch(url, { signal: AbortSignal.timeout(9500), redirect: 'error' });
  if (!res.ok) throw Error('Provider unavailable');
  let size = 0;
  const chunks = [];
  for await (const chunk of res.body) {
    size += chunk.length;
    if (size > max) throw Error('Response too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString();
}
function cache(load, ms) {
  let expiry = 0,
    value;
  return () => {
    if (Date.now() >= expiry) {
      expiry = Date.now() + ms;
      value = load().catch((e) => {
        expiry = Date.now() + 60000;
        throw e;
      });
    }
    return value;
  };
}
const registry = cache(
  async () => JSON.parse(await read('https://data.iana.org/rdap/dns.json', 500000)).services,
  86400000,
);
async function age(root) {
  const base = (await registry())
    .find(([zones]) => zones.includes(root.split('.').pop()))?.[1]
    .find((url) => url.startsWith('https://'));
  if (!base) return null;
  const record = JSON.parse(await read(new URL('domain/' + root, base), 1500000));
  const date = Date.parse(record.events?.find((e) => e.eventAction === 'registration')?.eventDate);
  return Number.isFinite(date) && date <= Date.now() ? Math.floor((Date.now() - date) / 86400000) : null;
}
export function digest(url) {
  const parsed = new URL(url);
  parsed.hash = '';
  return createHash('sha256').update(parsed.href).digest('hex');
}
const feed = cache(async () => {
  const lines = await read(source + 'phishing-links-ACTIVE1.txt', 16000000);
  const hashes = new Set();
  for (const line of lines.split(/\r?\n/)) {
    if (!/^https?:\/\//i.test(line)) continue;
    try {
      hashes.add(digest(line));
    } catch {}
  }
  if (!hashes.size) throw Error('Empty feed');
  return { hashes, updated: new Date().toISOString() };
}, 3600000);
export function validHost(host) {
  if (
    typeof host !== 'string' ||
    host.length > 253 ||
    !/^(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$/.test(host)
  )
    return false;
  const parsed = parse(host);
  return Boolean(parsed.isIcann && parsed.domain);
}
export function publicAddress(ip) {
  const a = ipaddr.parse(ip);
  return a.kind() === 'ipv4' && a.range() === 'unicast' && !/^168\.63\.129\.16$/.test(ip);
}
async function certificate(host) {
  // Resolve once, reject private or mixed answers, pin the address and verify the original name.
  const ips = await resolver.resolve4(host);
  if (!ips.length || !ips.every(publicAddress)) return null;
  return new Promise((resolve) => {
    const socket = connect({ host: ips[0], port: 443, servername: host, rejectUnauthorized: true });
    const stop = (v) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(v);
    };
    const timer = setTimeout(() => stop(null), 5500);
    socket.once('secureConnect', () =>
      stop({ status: 'Valid', expires: socket.getPeerCertificate().valid_to }),
    );
    socket.once('error', (e) =>
      stop(
        {
          CERT_HAS_EXPIRED: { status: 'Expired' },
          ERR_TLS_CERT_ALTNAME_INVALID: { status: 'Hostname mismatch' },
          CERT_NOT_YET_VALID: { status: 'Not yet valid' },
          DEPTH_ZERO_SELF_SIGNED_CERT: { status: 'Self-signed' },
        }[e.code] || null,
      ),
    );
    socket.once('close', () => stop(null));
  });
}
export async function check(host, hash) {
  const root = parse(host).domain;
  const [days, tls, list] = await Promise.all([
    age(root).catch(() => null),
    certificate(host).catch(() => null),
    feed().catch(() => null),
  ]);
  return {
    root,
    days,
    tls,
    match: list ? list.hashes.has(hash) : null,
    feedAt: list?.updated,
    at: new Date().toISOString(),
  };
}
