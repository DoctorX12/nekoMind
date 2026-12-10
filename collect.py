"""Collect share links in feed order. Write only aggregate counts to the log."""
import base64
import concurrent.futures
import html
import json
import os
import re
import sys
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

PROTOCOLS = ('ss', 'vmess', 'vless', 'trojan')
LINK = re.compile(r"""(?:ss|vmess|vless|trojan)://[^\s<>"'`]+""")
V2 = 'https://v2nodes.com'
RAW = 'https://raw.githubusercontent.com/'
SOURCES = [V2 + '/'] + [f'{V2}/country/{cc}/' for cc in ('us','gb','nl','pl','de','fr','fi')]
for base in ('barry-far/V2ray-config/main/Splitted-By-Protocol/',
             'MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/'):
    SOURCES.extend(RAW + base + proto + '.txt' for proto in PROTOCOLS)
SOURCES += ['https://openproxylist.com/v2ray/rawlist/text', 'https://vpn.fail/free-proxy/configs.txt']
SOURCES += ['https://t.me/s/' + c for c in ('v2ray_configs_pools','v2rayngvpn','privatevpns','free1ss','VlessConfig')]


def fetch(url):
    request = Request(url, headers={'User-Agent': 'nekoMind/1.0'})
    with urlopen(request, timeout=12) as response:
        data = response.read(12_000_001)
    if len(data) > 12_000_000:
        raise ValueError('oversize')
    return data.decode('utf-8', errors='replace')


def decode(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)).decode()


def endpoint(link):
    proto, value = link.split('://', 1)
    if proto == 'vmess':
        config = json.loads(decode(value.split('#')[0]))
        if not config.get('id'):
            raise ValueError('missing id')
        host, port = config['add'], int(config['port'])
    else:
        if proto == 'ss' and '@' not in value.split('#')[0].split('?')[0]:
            value = decode(value.split('#')[0].split('?')[0].rstrip('/'))
        address = urlsplit('//' + value)
        if not address.username:
            raise ValueError('missing credentials')
        host, port = address.hostname, address.port
    if not host or not port or not 1 <= port <= 65535:
        raise ValueError('invalid endpoint')
    return proto, host.strip('[]').lower(), port


def links(page):
    return LINK.findall(html.unescape(page))


def collect_source(url):
    entries = []
    posts = {}
    failures = 0
    try:
        page = fetch(url)
        if url.startswith(V2 + '/'):
            entries.extend(links(page))
            paths = dict.fromkeys(re.findall(r'href="(/servers/\d+/)"', page))
            for path in paths:
                try:
                    entries.extend(links(fetch(V2 + path)))
                except Exception:
                    failures += 1
        elif url.startswith('https://t.me/'):
            for _ in range(100):
                chunks = re.split(r'data-post="[^"/]+/(\d+)"', page)
                previous = len(posts)
                for ident, body in zip(chunks[1::2], chunks[2::2]):
                    posts[int(ident)] = body
                if len(posts) >= 100 or len(posts) == previous:
                    break
                page = fetch(url + '?before=' + str(min(posts)))
        else:
            entries = links(page)
            if not entries:
                entries = links(decode(''.join(page.split())))
    except Exception:
        failures += 1
    for ident in sorted(posts, reverse=True)[:100]:
        entries.extend(links(posts[ident]))
    return entries, min(100, len(posts)), failures


def main(path):
    unique = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for url, (entries, posts, errors) in zip(SOURCES, pool.map(collect_source, SOURCES)):
            before = len(unique)
            valid = 0
            for link in entries:
                try:
                    key = endpoint(link)
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    continue
                valid += 1
                unique.setdefault(key, link)
            print(f'{url} parsed={valid} added={len(unique)-before} posts={posts} errors={errors}', flush=True)
    if not unique:
        raise SystemExit('Empty collection')
    os.umask(0o077)
    with open(path, 'w') as out:
        out.write('\n'.join(unique.values()) + '\n')
    print('Bundle entries:', len(unique))


if __name__ == '__main__':
    main(sys.argv[1])
