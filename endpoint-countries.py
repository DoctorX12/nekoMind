"""Match the tested IPv4 and IPv6 endpoints against IPtoASN country ranges."""
import ipaddress
import json
import re
import sys
import tarfile
import urllib.request


def lookup(addresses):
    targets = {4: [], 6: []}
    for address in set(addresses):
        ip = ipaddress.ip_address(address)
        targets[ip.version].append((int(ip), address))
    countries = {}
    registry = "https://registry.npmjs.org/@ip-location-db%2fiptoasn-country/latest"
    with urllib.request.urlopen(registry, timeout=20) as response:
        version = json.load(response)["version"]
    if not re.fullmatch(r"[0-9.]+", version):
        raise ValueError("Unexpected country database version")
    url = f"https://registry.npmjs.org/@ip-location-db/iptoasn-country/-/iptoasn-country-{version}.tgz"
    with urllib.request.urlopen(url, timeout=30) as response, tarfile.open(fileobj=response, mode="r|gz") as archive:
        for member in archive:
            match = re.fullmatch(r"package/iptoasn-country-ipv([46])-num\.csv", member.name)
            if not match or not member.isfile():
                continue
            pending = sorted(targets[int(match[1])], reverse=True)
            for row in archive.extractfile(member):
                if not pending:
                    break
                first, last, code = row.decode().strip().split(",")
                while pending and pending[-1][0] <= int(last):
                    value, address = pending.pop()
                    if value >= int(first) and re.fullmatch("[A-Z]{2}", code):
                        countries[address] = code
    return countries


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf8") as source:
        print(json.dumps(lookup(json.load(source))))
