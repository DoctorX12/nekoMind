import { isIPv4 } from 'node:net';

export async function collectEdgeIpv4(fetchText, privateV4) {
  const posts = new Map();
  const url = 'https://t.me/s/ippscan';
  for (let page = 0; page < 5 && posts.size < 20; page++) {
    const before = posts.size ? Math.min(...posts.keys()) : null;
    const html = await fetchText(before ? url + '?before=' + before : url);
    const chunks = html.split(/data-post=["']ippscan\/(\d+)["']/i);
    const previous = posts.size;
    for (let i = 1; i < chunks.length; i += 2) {
      const id = Number(chunks[i]);
      if (before && id >= before) continue;
      const message = chunks[i + 1].match(/<div\b[^>]*\btgme_widget_message_text\b[^>]*>([\s\S]*?)<\/div>/i);
      posts.set(id, (message?.[1] ?? '').replace(/<[^>]+>|&nbsp;/gi, ' '));
    }
    if (posts.size === previous) break;
  }
  if (posts.size < 20) throw new Error('Incomplete ippscan history');
  const addresses = new Set();
  for (const id of [...posts.keys()].sort((a, b) => b - a).slice(0, 20)) {
    const text = posts.get(id);
    if (!/Cloudflare\s+IP\s+CDN/i.test(text)) continue;
    for (const token of text.split(/\s+/)) {
      if (isIPv4(token) && !privateV4.check(token) &&
          !/^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(token)) addresses.add(token);
    }
  }
  return [...addresses];
}
