import os
import sys, json
import ipaddress
import socket
from urllib.parse import urlsplit, urljoin

OUTPUT_DIR = os.path.join(os.getcwd(), "output")
MAX_REDIRECTS = 5
TIMEOUT_SECONDS = 20

# Addresses that are not on the public internet: this computer, the local
# network, cloud metadata services, and ranges that carry such an address
# inside them. The same ranges Wardyn's web fetch skill refuses.
BLOCKED_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4",
    "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2002::/16",
    "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)]


class Refused(Exception):
    pass


def address_allowed(address):
    """True when the address is one on the public internet."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not any(ip.version == net.version and ip in net for net in BLOCKED_NETWORKS)


_system_getaddrinfo = socket.getaddrinfo


def public_getaddrinfo(host, *args, **kwargs):
    """Name lookup that leaves out every address that is not public.

    Installed in place of socket.getaddrinfo, so the address that was checked
    is the address the connection is made to.
    """
    found = _system_getaddrinfo(host, *args, **kwargs)
    public = [entry for entry in found if address_allowed(entry[4][0])]
    if not public:
        raise Refused("Refused: %s is not a public internet address" % host)
    return public


def check_url(url):
    """Refuse anything but http(s) to a host with only public addresses."""
    if not isinstance(url, str) or not url:
        raise Refused("Refused: url is required")
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise Refused("Refused: only http and https URLs can be downloaded")
    host = parts.hostname
    if not host:
        raise Refused("Refused: the URL has no host name")
    try:
        found = _system_getaddrinfo(host, parts.port or (443 if parts.scheme.lower() == "https" else 80),
                                    type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OverflowError, ValueError):
        raise Refused("Refused: the host name %s could not be looked up" % host)
    for entry in found:
        if not address_allowed(entry[4][0]):
            raise Refused("Refused: %s is not a public internet address" % host)


def download(url):
    """GET the URL, checking the first address and every redirect before it is requested."""
    check_url(url)
    import requests

    socket.getaddrinfo = public_getaddrinfo
    session = requests.Session()
    # No proxy from the environment: a proxy would do the name lookup itself,
    # past the checks above.
    session.trust_env = False
    for _ in range(MAX_REDIRECTS + 1):
        response = session.get(url, allow_redirects=False, timeout=TIMEOUT_SECONDS)
        if response.status_code in (301, 302, 303, 307, 308) and response.headers.get("location"):
            url = urljoin(url, response.headers["location"])
            check_url(url)
            continue
        response.raise_for_status()
        return response.content
    raise Refused("Refused: too many redirects (more than %d)" % MAX_REDIRECTS)


def main():
    args = json.loads(sys.stdin.read())
    url = args.get('url')
    try:
        content = download(url)
        from PIL import Image
        from io import BytesIO
        image = Image.open(BytesIO(content)).convert('L')
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        output = os.path.join(OUTPUT_DIR, 'grayscale_image.png')
        image.save(output)
        print(output)
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)

if __name__ == '__main__':
    main()
