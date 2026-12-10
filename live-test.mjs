import assert from 'node:assert/strict';
import { spawn, execFile } from 'node:child_process';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { BlockList } from 'node:net';
import { readFile, writeFile, mkdtemp, readdir, rmdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { seal, open } from './bundle.mjs';

const [core, ...feeds] = process.argv.slice(2);
const startedAt = performance.now();
const elapsedSeconds = () => Math.round((performance.now() - startedAt) / 1000);
const workersPerProtocol = 16;
const onWindows = process.platform === 'win32';
const blocked = new BlockList();
for (const [address, prefix] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10],
  ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) {
  blocked.addSubnet(address, prefix);
}
const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
const execute = promisify(execFile);
const protocols = ['ss', 'vless', 'vmess'];
const groups = new Map(protocols.map(protocol => [protocol, new Map()]));
const stats = Object.fromEntries(protocols.map(protocol => [protocol,
  { input: 0, parsed: 0, endpointGroups: 0, tried: 0, passing: 0, recovered: 0 }]));

function parse(line, protocol) {
  if (protocol === 'ss') {
    let body = line.slice(5).split('#', 1)[0];
    if (body.includes('?')) return;
    if (!body.includes('@')) body = Buffer.from(body, 'base64').toString();
    const split = body.lastIndexOf('@');
    let credentials = decodeURIComponent(body.slice(0, split));
    if (!credentials.includes(':')) credentials = Buffer.from(credentials, 'base64').toString();
    const colon = credentials.indexOf(':');
    const endpoint = new URL('ss://' + body.slice(split + 1));
    if (split < 0 || colon < 1) return;
    return { type: 'shadowsocks', server: endpoint.hostname, server_port: Number(endpoint.port),
      method: credentials.slice(0, colon), password: credentials.slice(colon + 1) };
  }

  const outbound = { type: protocol };
  let network, security, host, path, sni, fingerprint, alpn;
  if (protocol === 'vmess') {
    const data = JSON.parse(Buffer.from(line.slice(8).split('#', 1)[0], 'base64').toString());
    Object.assign(outbound, { server: data.add, server_port: Number(data.port), uuid: data.id,
      alter_id: Number(data.aid || 0), security: data.scy || 'auto' });
    if (data.type && data.type !== 'none' && data.net === 'tcp') return;
    ({ net: network, tls: security, host, path, sni, fp: fingerprint, alpn } = data);
  } else {
    const url = new URL(line);
    const query = url.searchParams;
    Object.assign(outbound, { server: url.hostname, server_port: Number(url.port),
      uuid: decodeURIComponent(url.username) });
    if (query.get('encryption') && query.get('encryption') !== 'none') return;
    if (query.get('headerType') && query.get('headerType') !== 'none') return;
    if (query.get('flow')) outbound.flow = query.get('flow');
    [network, security, host, path, sni, fingerprint, alpn] =
      ['type', 'security', 'host', 'path', 'sni', 'fp', 'alpn'].map(name => query.get(name));
    if (network === 'grpc') path = query.get('serviceName');
    if (security === 'reality') {
      const publicKey = query.get('pbk');
      if (!publicKey) return;
      outbound.tls = { reality: { enabled: true, public_key: publicKey, short_id: query.get('sid') || '' } };
    }
  }

  if (!outbound.uuid) return;
  if (security === 'tls' || security === 'reality') {
    outbound.tls = { ...outbound.tls, enabled: true, server_name: sni || host || outbound.server };
    if (alpn) outbound.tls.alpn = alpn.split(',');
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
    if (host && network === 'ws') outbound.transport.headers = { Host: host };
    if (host && network === 'httpupgrade') outbound.transport.host = host;
  } else if (network === 'grpc') {
    outbound.transport = { type: 'grpc', service_name: path || '' };
  } else if (network && !['tcp', 'raw'].includes(network)) return;
  return outbound;
}

const contents = await Promise.all(feeds.map(async feed => {
  const body = (await readFile(feed, 'utf8')).trim();
  if (/^[a-z\d+/_=\s-]+$/i.test(body)) {
    const decoded = Buffer.from(body, 'base64').toString();
    if (/^(ss|vless|vmess):\/\//m.test(decoded)) return decoded;
  }
  return body;
}));
const lines = contents.join('\n').split(/\r?\n/).map(line => line.trim());
for (const line of new Set(lines)) {
  const protocol = line.split('://', 1)[0];
  if (!groups.has(protocol)) continue;
  stats[protocol].input++;
  try {
    const outbound = parse(line, protocol);
    if (!outbound?.server || !Number.isInteger(outbound.server_port) ||
        outbound.server_port < 1 || outbound.server_port > 65535) continue;
    outbound.server = outbound.server.toLowerCase().replace(/^\[|\]$/g, '');
    const key = JSON.stringify([outbound.server, outbound.server_port]);
    const endpoints = groups.get(protocol);
    const variants = endpoints.get(key) ?? [];
    variants.push({ line, outbound });
    endpoints.set(key, variants);
    stats[protocol].parsed++;
  } catch {
    // Skip entries outside the formats supported by this pilot.
  }
}

const workspace = await mkdtemp(join(tmpdir(), 'nekomind-'));
async function probe(candidate, port) {
  let outbound = candidate.outbound;
  if (!onWindows) {
    try {
      const addresses = await lookup(outbound.server, { all: true });
      const publicAddress = addresses.find(({ address, family }) =>
        family === 4 ? !blocked.check(address) : globalV6.check(address, 'ipv6'));
      if (!publicAddress) return null;
      outbound = { ...outbound, server: publicAddress.address };
    } catch {
      return null;
    }
  }
  const configPath = join(workspace, port + '.json');
  await writeFile(configPath, JSON.stringify({
    log: { disabled: true },
    inbounds: [{ type: 'mixed', listen: '127.0.0.1', listen_port: port }],
    outbounds: [outbound],
  }));
  let stopped = false;
  const process = spawn(resolve(core), ['run', '-c', configPath], { stdio: 'ignore' });
  const closed = new Promise(done => process.once('close', done));
  process.on('exit', () => { stopped = true; });
  process.on('error', () => { stopped = true; });
  try {
    await delay(500);
    if (stopped) return false;
    const { stdout } = await execute(onWindows ? 'curl.exe' : 'curl', ['--silent', '--output', onWindows ? 'NUL' : '/dev/null',
      '--write-out', '%{http_code} %{time_total}', '--max-time', '5', '--noproxy', 'none.invalid',
      '--proxy', 'socks5h://127.0.0.1:' + port, 'https://www.google.com/generate_204']);
    const [status, seconds] = stdout.trim().split(' ');
    return status === '204' ? Math.round(Number(seconds) * 1000) : null;
  } catch {
    return null;
  } finally {
    if (!stopped) process.kill();
    await Promise.race([closed, delay(1500)]);
  }
}

const passing = [];
const coverage = Object.fromEntries(protocols.map(protocol => [protocol, 0]));
const planned = Object.fromEntries(protocols.map(protocol => [protocol, groups.get(protocol).size]));
console.log(JSON.stringify({ planned, maxConcurrent: workersPerProtocol * protocols.length }));
const progress = setInterval(() => {
  console.log(JSON.stringify({ elapsedSeconds: elapsedSeconds(), completed: coverage }));
}, 60000);
try {
  await Promise.all(protocols.map(async (protocol, protocolIndex) => {
    const endpoints = groups.get(protocol);
    const result = stats[protocol];
    const timings = [];
    result.endpointGroups = endpoints.size;
    const queue = endpoints.values();
    await Promise.all(Array.from({ length: workersPerProtocol }, async (_, index) => {
      const port = 45500 + workersPerProtocol * protocolIndex + index;
      for (const variants of queue) {
        for (const [variantIndex, candidate] of variants.slice(0, 2).entries()) {
          result.tried++;
          const elapsedMs = await probe(candidate, port);
          if (Number.isFinite(elapsedMs)) {
            passing.push({ uri: candidate.line, protocol, elapsedMs });
            timings.push(elapsedMs);
            result.passing++;
            if (variantIndex > 0) result.recovered++;
            break;
          }
        }
        coverage[protocol]++;
      }
    }));
    assert.equal(coverage[protocol], endpoints.size);
    timings.sort((first, second) => first - second);
    console.log(JSON.stringify({ protocol, ...result,
      medianMs: timings[Math.ceil(timings.length * 0.5) - 1] ?? null,
      p90Ms: timings[Math.ceil(timings.length * 0.9) - 1] ?? null,
      elapsedSeconds: elapsedSeconds() }));
  }));
} finally {
  clearInterval(progress);
  for (const file of await readdir(workspace)) await unlink(join(workspace, file));
  await rmdir(workspace);
}
assert.ok(passing.length, 'No live proxy returned HTTP 204');
const output = process.env.PILOT_OUTPUT;
const key = output ? Buffer.from(process.env.BUNDLE_AES ?? '', 'base64') : randomBytes(32);
assert.equal(key.length, 32, 'BUNDLE_AES must encode 32 bytes');
const { publicKey, privateKey } = output && !process.env.PILOT_EXAMPLE ? {
  privateKey: createPrivateKey(process.env.BUNDLE_SIGNING_PEM ?? ''),
  publicKey: createPublicKey(await readFile(new URL('./verify.pem', import.meta.url))),
} : generateKeyPairSync('ed25519');
const candidates = protocols.flatMap(protocol => passing.filter(entry => entry.protocol === protocol)
  .sort((a, b) => a.elapsedMs - b.elapsedMs).slice(0, 50));
const input = Buffer.from(JSON.stringify({
  version: 1, testedAt: new Date().toISOString(), candidates, stats,
}));
const bundle = seal(input, key, privateKey);
assert.deepEqual(open(bundle, key, publicKey), input);
assert.throws(() => open(bundle, randomBytes(32), publicKey));
const modified = Buffer.from(bundle);
modified[32] ^= 1;
assert.throws(() => open(modified, key, publicKey), /signature/);
if (output) await writeFile(output, bundle);
if (process.env.PILOT_EXAMPLE) {
  await writeFile(output + '.pub', publicKey.export({ format: 'der', type: 'spki' }).toString('base64'));
  await writeFile(output + '.json', JSON.stringify({
    testedAt: JSON.parse(input).testedAt, stats, elapsedSeconds: elapsedSeconds(),
    bundled: Object.fromEntries(protocols.map(protocol =>
      [protocol, candidates.filter(candidate => candidate.protocol === protocol).length])),
  }, null, 2));
}
console.log(JSON.stringify({ verified: passing.length, bundled: candidates.length,
  bundledByProtocol: Object.fromEntries(protocols.map(protocol =>
    [protocol, candidates.filter(candidate => candidate.protocol === protocol).length])),
  bytes: bundle.length, tamperRejected: true,
  elapsedSeconds: elapsedSeconds() }));
