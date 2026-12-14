// Daily pipeline: fetch share links, remove duplicates, drop endpoints that fail a TCP
// connect, drop configs that fail a real-delay (URL test through sing-box), then seal
// the survivors into a signed, encrypted CB01 bundle. Logs contain aggregate counts only.
//
// Usage: node daily.mjs <sing-box binary> <output dir>
// Env:   BUNDLE_AES (base64 32 bytes), BUNDLE_SIGNING_PEM (Ed25519 PKCS#8 PEM).
//        LOCAL_EXAMPLE=1 uses throwaway keys instead (for local runs only).
import assert from 'node:assert/strict';
import { collectEdgeIpv4 } from './ippscan.mjs';
import { verifiedExitCountry } from './exit-country.mjs';
import { execFile, spawn } from 'node:child_process';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { BlockList, Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { open, seal } from './bundle.mjs';

const [core, outDir] = process.argv.slice(2);
if (!core || !outDir) throw new Error('Usage: node daily.mjs <sing-box> <output dir>');

const settings = {
  tcpTimeoutMs: 3000,
  tcpConcurrency: 400,
  delayUrl: process.env.DELAY_URL || 'https://www.gstatic.com/generate_204',
  delayTimeoutMs: 5000,
  batchSize: 200,        // outbounds per sing-box process
  parallelBatches: 4,    // sing-box processes at once
  requestsPerBatch: 50,  // concurrent URL tests per process
  maxPerProtocol: Number(process.env.MAX_PER_PROTOCOL || 0), // 0 = keep every passing config
};

const PROTOCOLS = ['ss', 'vmess', 'vless', 'trojan'];
const V2 = 'https://v2nodes.com';
const RAW = 'https://raw.githubusercontent.com/';
const SOURCES = [
  V2 + '/', ...['us', 'gb', 'nl', 'pl', 'de', 'fr', 'fi'].map(cc => `${V2}/country/${cc}/`),
  ...['barry-far/V2ray-config/main/Splitted-By-Protocol/',
    'MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/']
    .flatMap(base => PROTOCOLS.map(protocol => `${RAW}${base}${protocol}.txt`)),
  'https://openproxylist.com/v2ray/rawlist/text',
  'https://vpn.fail/free-proxy/configs.txt',
  ...['v2ray_configs_pools', 'v2rayngvpn', 'privatevpns', 'free1ss', 'VlessConfig']
    .map(channel => 'https://t.me/s/' + channel),
];

const startedAt = performance.now();
const seconds = () => Math.round((performance.now() - startedAt) / 1000);
const log = value => console.log(JSON.stringify(value));

async function pool(items, limit, worker) {
  const iterator = items[Symbol.iterator]();
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    for (const item of iterator) await worker(item);
  }));
}

// ---------------------------------------------------------------- 1. fetch
async function fetchText(url) {
  const response = await fetch(url, {
    headers: { 'User-Agent': 'Mozilla/5.0 nekoMind/2.0' }, signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error('HTTP ' + response.status);
  const text = await response.text();
  if (text.length > 20_000_000) throw new Error('oversize');
  return text;
}

const unescapeHtml = text => text.replace(/&(amp|lt|gt|quot|#39|#x27);/g, (_, name) =>
  ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", '#x27': "'" })[name]);
const LINK = /(?:ss|vmess|vless|trojan):\/\/[^\s<>"'`]+/g;
const findLinks = text => unescapeHtml(text).match(LINK) ?? [];

function decodeBase64(value) {
  return Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString();
}

async function collect(url) {
  const links = [];
  if (url.startsWith(V2)) {
    const page = await fetchText(url);
    links.push(...findLinks(page));
    const paths = [...new Set([...page.matchAll(/href="(\/servers\/\d+\/)"/g)].map(m => m[1]))];
    await pool(paths, 8, async path => {
      try { links.push(...findLinks(await fetchText(V2 + path))); } catch { /* skip page */ }
    });
  } else if (url.startsWith('https://t.me/')) {
    const posts = new Map();
    let page = await fetchText(url);
    for (let i = 0; i < 10 && posts.size < 100; i++) {
      const chunks = page.split(/data-post="[^"/]+\/(\d+)"/);
      const before = posts.size;
      for (let j = 1; j < chunks.length; j += 2) posts.set(Number(chunks[j]), chunks[j + 1]);
      if (posts.size === before) break;
      page = await fetchText(url + '?before=' + Math.min(...posts.keys()));
    }
    for (const id of [...posts.keys()].sort((a, b) => b - a).slice(0, 100)) {
      links.push(...findLinks(posts.get(id)));
    }
  } else {
    const body = await fetchText(url);
    links.push(...findLinks(body));
    if (!links.length) links.push(...findLinks(decodeBase64(body.replace(/\s+/g, ''))));
  }
  return links;
}

// ---------------------------------------------------------------- 2. parse + dedupe
function parse(line) {
  const protocol = line.split('://', 1)[0];
  if (protocol === 'ss') {
    let body = line.slice(5).split('#', 1)[0];
    if (body.includes('?')) return; // plugins are not supported
    if (!body.includes('@')) body = decodeBase64(body.replace(/\/$/, ''));
    const split = body.lastIndexOf('@');
    if (split < 0) return;
    let credentials = decodeURIComponent(body.slice(0, split));
    if (!credentials.includes(':')) credentials = decodeBase64(credentials);
    const colon = credentials.indexOf(':');
    if (colon < 1) return;
    const endpoint = new URL('ss://' + body.slice(split + 1).replace(/\/$/, ''));
    return { type: 'shadowsocks', server: endpoint.hostname, server_port: Number(endpoint.port),
      method: credentials.slice(0, colon), password: credentials.slice(colon + 1) };
  }

  const outbound = { type: protocol };
  let network, security, host, path, sni, fingerprint, alpn, insecure;
  if (protocol === 'vmess') {
    const data = JSON.parse(decodeBase64(line.slice(8).split('#', 1)[0]));
    Object.assign(outbound, { server: String(data.add), server_port: Number(data.port),
      uuid: data.id, alter_id: Number(data.aid || 0), security: data.scy || 'auto' });
    if (data.type && data.type !== 'none' && (data.net || 'tcp') === 'tcp') return;
    ({ net: network, tls: security, host, path, sni, fp: fingerprint, alpn } = data);
    if (!outbound.uuid) return;
  } else if (protocol === 'vless' || protocol === 'trojan') {
    const url = new URL(line);
    const query = url.searchParams;
    Object.assign(outbound, { server: url.hostname, server_port: Number(url.port) });
    const secret = decodeURIComponent(url.username);
    if (!secret) return;
    if (protocol === 'vless') {
      outbound.uuid = secret;
      if (query.get('encryption') && query.get('encryption') !== 'none') return;
      if (query.get('flow')) outbound.flow = query.get('flow');
    } else {
      outbound.password = secret;
    }
    if (query.get('headerType') && query.get('headerType') !== 'none') return;
    [network, security, host, path, sni, fingerprint, alpn] =
      ['type', 'security', 'host', 'path', 'sni', 'fp', 'alpn'].map(name => query.get(name));
    if (protocol === 'trojan' && !security) security = 'tls';
    insecure = query.get('allowInsecure') === '1' || query.get('insecure') === '1';
    if (network === 'grpc') path = query.get('serviceName');
    if (security === 'reality') {
      const publicKey = query.get('pbk');
      if (!publicKey) return;
      outbound.tls = { reality: { enabled: true, public_key: publicKey, short_id: query.get('sid') || '' } };
    }
  } else {
    return;
  }

  if (security === 'tls' || security === 'reality') {
    outbound.tls = { ...outbound.tls, enabled: true, server_name: sni || host || outbound.server };
    if (insecure) outbound.tls.insecure = true;
    if (alpn) outbound.tls.alpn = String(alpn).split(',');
    if (fingerprint || security === 'reality') {
      outbound.tls.utls = { enabled: true, fingerprint: fingerprint || 'chrome' };
    }
  } else if (security && security !== 'none') return;

  if (network === 'ws' || network === 'httpupgrade') {
    const endpoint = new URL(path || '/', 'http://placeholder.invalid');
    outbound.transport = { type: network, path: endpoint.pathname + endpoint.search };
    if (network === 'ws' && endpoint.searchParams.has('ed')) {
      outbound.transport.path = endpoint.pathname;
      outbound.transport.max_early_data = Number(endpoint.searchParams.get('ed'));
      outbound.transport.early_data_header_name = 'Sec-WebSocket-Protocol';
    }
    const hostHeader = host || outbound.server;
    if (network === 'ws') outbound.transport.headers = { Host: hostHeader };
    else outbound.transport.host = hostHeader;
  } else if (network === 'grpc') {
    outbound.transport = { type: 'grpc', service_name: path || '' };
  } else if (network && !['tcp', 'raw'].includes(network)) return;
  return outbound;
}

// ---------------------------------------------------------------- 3. TCP test
const privateV4 = new BlockList();
for (const [address, prefix] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10],
  ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) privateV4.addSubnet(address, prefix);
const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');

async function tcpTest(host, port) {
  let addresses;
  try { addresses = await lookup(host, { all: true }); } catch { return null; }
  const address = addresses.find(({ address, family }) =>
    family === 4 ? !privateV4.check(address) : globalV6.check(address, 'ipv6'))?.address;
  if (!address) return null;
  return new Promise(done => {
    const socket = new Socket();
    const finish = ok => { socket.destroy(); done(ok ? address : null); };
    socket.setTimeout(settings.tcpTimeoutMs, () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, address, () => finish(true));
  });
}

// ---------------------------------------------------------------- 4. real delay test
const execute = promisify(execFile);
const workspace = await mkdtemp(join(tmpdir(), 'nekomind-'));

async function validConfig(path) {
  try { await execute(resolve(core), ['check', '-c', path]); return true; } catch { return false; }
}

async function exitCountry(port) {
  try {
    const { stdout } = await execute('curl', [
      '-q', '--silent', '--fail', '--max-time', '5', '--max-filesize', '4096',
      '--noproxy', '', '--proxy', 'socks5h://127.0.0.1:' + port,
      '--write-out', '\n%{http_code}', 'https://www.cloudflare.com/cdn-cgi/trace',
    ], { timeout: 6500, maxBuffer: 8192 });
    return stdout.endsWith('\n200') ? verifiedExitCountry(stdout.slice(0, -4)) : '';
  } catch {
    return '';
  }
}

async function runBatch(entries, port, results) {
  if (!entries.length) return;
  const secret = randomBytes(16).toString('hex');
  const firstPort = 21000 + (port - 47100) * settings.batchSize;
  const config = {
    log: { disabled: true },
    outbounds: [...entries.map((entry, index) => ({ ...entry.testOutbound, tag: 'p' + index })),
      { type: 'direct', tag: 'direct' }],
    inbounds: entries.map((_, index) => ({
      type: 'socks', tag: 'in' + index, listen: '127.0.0.1', listen_port: firstPort + index,
    })),
    route: {
      rules: entries.map((_, index) => ({ inbound: ['in' + index], action: 'route', outbound: 'p' + index })),
      final: 'direct',
    },
    experimental: { clash_api: { external_controller: '127.0.0.1:' + port, secret } },
  };
  const path = join(workspace, port + '.json');
  await writeFile(path, JSON.stringify(config));
  if (!(await validConfig(path))) {
    // One malformed outbound rejects the whole file; split until the bad ones are isolated.
    if (entries.length === 1) return;
    const half = Math.ceil(entries.length / 2);
    await runBatch(entries.slice(0, half), port, results);
    await runBatch(entries.slice(half), port, results);
    return;
  }
  const child = spawn(resolve(core), ['run', '-c', path], { stdio: 'ignore' });
  let exited = false;
  const closed = new Promise(done => child.once('close', () => { exited = true; done(); }));
  const api = (route, timeout) => fetch(`http://127.0.0.1:${port}${route}`, {
    headers: { Authorization: 'Bearer ' + secret }, signal: AbortSignal.timeout(timeout),
  });
  let split = false;
  try {
    let ready = false;
    for (let i = 0; i < 50 && !ready && !exited; i++) {
      await delay(100);
      ready = await api('/version', 1000).then(r => r.ok, () => false);
    }
    // A config that passes `check` can still fail at start; split the batch in that case.
    split = !ready && exited && entries.length > 1;
    const query = `?timeout=${settings.delayTimeoutMs}&url=${encodeURIComponent(settings.delayUrl)}`;
    if (ready) await pool([...entries.keys()], settings.requestsPerBatch, async index => {
      try {
        const response = await api(`/proxies/p${index}/delay${query}`, settings.delayTimeoutMs + 3000);
        const { delay: ms } = await response.json();
        if (response.ok && Number.isFinite(ms) && ms > 0) results.set(entries[index], ms);
      } catch { /* failed real delay */ }
    });
    if (ready) await pool([...entries.keys()].filter(index => results.has(entries[index])), 8, async index => {
      entries[index].exitCountry = await exitCountry(firstPort + index);
    });
  } finally {
    child.kill();
    await Promise.race([closed, delay(2000)]);
  }
  if (split) {
    const half = Math.ceil(entries.length / 2);
    await runBatch(entries.slice(0, half), port, results);
    await runBatch(entries.slice(half), port, results);
  }
}

// ---------------------------------------------------------------- pipeline
try {
  const stats = Object.fromEntries(PROTOCOLS.map(p =>
    [p, { fetched: 0, unique: 0, tcpPassed: 0, delayPassed: 0, countryVerified: 0, bundled: 0 }]));
  const sourceStats = { sources: SOURCES.length, failed: 0 };

  const fetched = [];
  await pool(SOURCES, 8, async url => {
    try { fetched.push(...await collect(url)); } catch { sourceStats.failed++; }
  });
  log({ stage: 'fetch', ...sourceStats, links: fetched.length, elapsedSeconds: seconds() });

  const configs = new Map(); // normalized outbound -> entry
  for (const raw of fetched) {
    const line = raw.trim();
    const protocol = line.split('://', 1)[0];
    if (!stats[protocol]) continue;
    stats[protocol].fetched++;
    let outbound;
    try { outbound = parse(line); } catch { continue; }
    if (!outbound?.server || !Number.isInteger(outbound.server_port) ||
        outbound.server_port < 1 || outbound.server_port > 65535) continue;
    outbound.server = outbound.server.toLowerCase().replace(/^\[|\]$/g, '');
    const key = JSON.stringify(outbound); // ignores the #remark / vmess "ps" name
    if (!configs.has(key)) configs.set(key, { uri: line, protocol, outbound });
  }
  for (const entry of configs.values()) stats[entry.protocol].unique++;
  log({ stage: 'dedupe', unique: configs.size, elapsedSeconds: seconds() });

  const endpoints = new Map();
  for (const entry of configs.values()) {
    const key = `${entry.outbound.server}|${entry.outbound.server_port}`;
    if (!endpoints.has(key)) endpoints.set(key, []);
    endpoints.get(key).push(entry);
  }
  const reachable = [];
  await pool([...endpoints.values()], settings.tcpConcurrency, async group => {
    const address = await tcpTest(group[0].outbound.server, group[0].outbound.server_port);
    if (!address) return;
    for (const entry of group) {
      stats[entry.protocol].tcpPassed++;
      // Pin the address that passed so the delay test reaches the same host.
      entry.testOutbound = { ...entry.outbound, server: address };
      reachable.push(entry);
    }
  });
  log({ stage: 'tcp', endpoints: endpoints.size, reachableConfigs: reachable.length,
    elapsedSeconds: seconds() });

  const results = new Map();
  const batches = [];
  for (let i = 0; i < reachable.length; i += settings.batchSize) {
    batches.push(reachable.slice(i, i + settings.batchSize));
  }
  const ports = Array.from({ length: settings.parallelBatches }, (_, i) => 47100 + i);
  await pool(batches, settings.parallelBatches, async batch => {
    const port = ports.shift();
    try { await runBatch(batch, port, results); } finally { ports.push(port); }
  });
  for (const entry of results.keys()) stats[entry.protocol].delayPassed++;
  log({ stage: 'delay', passed: results.size, elapsedSeconds: seconds() });
  for (const entry of results.keys()) {
    if (entry.exitCountry) stats[entry.protocol].countryVerified++;
    else results.delete(entry);
  }
  log({ stage: 'exit-country', verified: results.size });
  assert.ok(results.size, 'No verified exit countries. Keeping the previous release.');

  const ipFile = join(workspace, 'endpoints.json');
  await writeFile(ipFile, JSON.stringify([...results.keys()].map(entry => entry.testOutbound.server)));
  let countries = {};
  try {
    const script = fileURLToPath(new URL('./endpoint-countries.py', import.meta.url));
    const { stdout } = await execute('python3', [script, ipFile], { timeout: 90000 });
    countries = JSON.parse(stdout);
  } catch {
    log({ stage: 'endpoint-country', unavailable: true });
  }
  const candidates = PROTOCOLS.flatMap(protocol => {
    const passing = [...results].filter(([entry]) => entry.protocol === protocol)
      .sort((a, b) => a[1] - b[1]);
    const kept = settings.maxPerProtocol ? passing.slice(0, settings.maxPerProtocol) : passing;
    stats[protocol].bundled = kept.length;
    return kept.map(([entry, elapsedMs]) => ({
      uri: entry.uri, protocol, elapsedMs,
      endpointCountry: countries[entry.testOutbound.server] ?? '',
      exitCountry: entry.exitCountry,
    }));
  });
  assert.ok(candidates.length && candidates.every(candidate => candidate.exitCountry), 'Missing verified exit country');

  // ------------------------------------------------------------ 5. seal
  const testedAt = new Date().toISOString();
  const edgeIpv4 = await collectEdgeIpv4(fetchText, privateV4).catch(() => {
    log({ stage: 'ippscan', unavailable: true });
    return [];
  });
  const payload = Buffer.from(JSON.stringify({ version: 1, testedAt, candidates, edgeIpv4, stats }));
  let key, privateKey, publicKey;
  if (process.env.LOCAL_EXAMPLE) {
    key = randomBytes(32);
    ({ privateKey, publicKey } = generateKeyPairSync('ed25519'));
  } else {
    key = Buffer.from(process.env.BUNDLE_AES ?? '', 'base64');
    privateKey = createPrivateKey(process.env.BUNDLE_SIGNING_PEM ?? '');
    publicKey = createPublicKey(await readFile(new URL('./verify.pem', import.meta.url)));
  }
  assert.equal(key.length, 32, 'BUNDLE_AES must encode 32 bytes');
  const bundle = seal(payload, key, privateKey);
  assert.deepEqual(open(bundle, key, publicKey), payload, 'Signing key does not match verify.pem');
  assert.throws(() => open(bundle, randomBytes(32), publicKey));
  const tampered = Buffer.from(bundle);
  tampered[40] ^= 1;
  assert.throws(() => open(tampered, key, publicKey), /signature/);
  assert.equal(bundle.includes(Buffer.from('://')), false);

  await mkdir(outDir, { recursive: true, mode: 0o700 });
  await writeFile(join(outDir, 'starter.bundle'), bundle);
  const summary = { testedAt, elapsedSeconds: seconds(), bytes: bundle.length,
    endpointCountryCount: candidates.filter(c => c.endpointCountry).length,
    exitCountryCount: candidates.filter(c => c.exitCountry).length,
    bundled: candidates.length, edgeIpv4Count: edgeIpv4.length, sources: sourceStats, stats };
  await writeFile(join(outDir, 'stats.json'), JSON.stringify(summary, null, 2));
  if (process.env.LOCAL_EXAMPLE) {
    await writeFile(join(outDir, 'test-aes.b64'), key.toString('base64') + '\n', { mode: 0o600 });
    await writeFile(join(outDir, 'starter.bundle.pub'),
      publicKey.export({ format: 'der', type: 'spki' }).toString('base64'));
  }
  log({ stage: 'done', ...summary });
} finally {
  await rm(workspace, { recursive: true, force: true });
}
