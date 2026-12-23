"""Decide which addresses may be connected to: lab addresses only."""

import ipaddress
import queue
import socket
import threading

# An allow list: anything not named here is refused, including every public
# address, link-local (cloud metadata lives there) and carrier-grade NAT space.
_LAB = tuple(map(ipaddress.ip_network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7")))
_METADATA = ipaddress.ip_address("fd00:ec2::254")


class Blocked(Exception):
    pass


def is_lab(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and (ip.scope_id is not None or ip == _METADATA):
        return False
    return any(ip in net for net in _LAB)


def require_lab(address):
    """There is no flag, variable or file that changes what this accepts."""
    if not is_lab(address):
        raise Blocked(f"refused {address}: only loopback and private lab addresses are scanned")


def lookup(host, port):
    return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def resolve(host, port, timeout, lookup=lookup):
    """Return the addresses for host, all of them checked."""
    answers = queue.Queue()

    def work():
        try:
            answers.put(lookup(host, port))
        except Exception as error:
            answers.put(error)

    threading.Thread(target=work, daemon=True).start()
    try:
        found = answers.get(timeout=max(timeout, 0))
    except queue.Empty:
        raise TimeoutError("name lookup timed out") from None
    if isinstance(found, Exception) or not found:
        raise OSError("name lookup failed")
    # One bad answer rejects the name: the next connection could get that one.
    for address in found:
        require_lab(address)
    return list(dict.fromkeys(found))
