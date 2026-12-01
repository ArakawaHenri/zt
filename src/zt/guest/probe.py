#!/usr/bin/env python3
"""In-container network reachability probe and ZT-INPUT control toggle.

Used during image verification from a second peer container (`probe`, `setup-ipv6`)
and inside the target container (`toggle out|in <net_mode>`).
"""
import concurrent.futures
import errno
import json
import os
import socket
import subprocess
import sys
import time


def default_wan():
    try:
        with open('/run/zt/wan.env', encoding='utf-8') as handle:
            for line in handle:
                if line.startswith('WAN='):
                    val = line.split('=', 1)[1].strip()
                    if val:
                        return val
    except OSError:
        pass
    proc = subprocess.run(
        ['ip', '-4', 'route', 'show', 'default'],
        capture_output=True, text=True, check=False,
    )
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[1] == 'via':
            if not parts[4].startswith(('lo', 'tun', 'utun', 'vnic', 'tap', 'wg')):
                return parts[4]
    return ''


def link_subnet(wan):
    proc = subprocess.run(
        ['ip', '-4', 'route', 'show', 'dev', wan, 'scope', 'link'],
        capture_output=True, text=True, check=False,
    )
    for line in proc.stdout.splitlines():
        parts = line.split()
        if parts:
            return parts[0]
    return ''


def _sockaddr(address, port, wan=''):
    if ':' in address:
        scope_id = (
            socket.if_nametoindex(wan)
            if (wan and address.lower().startswith('fe80:'))
            else 0
        )
        return socket.AF_INET6, (address, port, 0, scope_id)
    return socket.AF_INET, (address, port)


def probe_tcp(address, port, timeout=4.0, wan=''):
    try:
        family, target = _sockaddr(address, port, wan)
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(target)
        return 'through'
    except OSError as error:
        return 'refused' if error.errno == errno.ECONNREFUSED else 'stopped'


def probe_udp(address, port, timeout=2.0, wan=''):
    try:
        family, target = _sockaddr(address, port, wan)
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(b'zt', target)
            return 'through' if sock.recvfrom(64)[0] == b'pong:zt' else 'stopped'
    except OSError:
        return 'stopped'


def _wait_link_local_ready(wan, timeout=3.0):
    """Wait briefly for peer container's own fe80:: address to finish IPv6 DAD."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = subprocess.run(
            ['ip', '-6', '-o', 'addr', 'show', 'dev', wan, 'scope', 'link'],
            capture_output=True, text=True, check=False,
        )
        for line in proc.stdout.splitlines():
            tokens = line.split()
            if 'inet6' in tokens and 'tentative' not in tokens and 'dadfailed' not in tokens:
                return
        time.sleep(0.1)


def cmd_probe(ipv4, ipv6, port):
    wan = default_wan() or 'eth0'
    if ipv6 and ipv6.lower().startswith('fe80:'):
        _wait_link_local_ready(wan)
    questions = [
        ('desktop over IPv4', probe_tcp, ipv4, 6901, ''),
        ('stand-in over IPv4', probe_tcp, ipv4, port, ''),
        ('stand-in UDP over IPv4', probe_udp, ipv4, port, ''),
    ]
    if ipv6:
        questions.append(('stand-in over IPv6', probe_tcp, ipv6, port, wan))
        questions.append(('stand-in UDP over IPv6', probe_udp, ipv6, port, wan))
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(questions)) as pool:
        futs = [
            (label, pool.submit(fn, addr, to, wan=iface))
            for label, fn, addr, to, iface in questions
        ]
        answers = {label: fut.result() for label, fut in futs}
    print(json.dumps(answers, sort_keys=True))


def cmd_guest_ipv6():
    """Report the target container's real IPv6 address on $wan (global preferred, else link-local)."""
    if not os.path.isdir('/proc/sys/net/ipv6'):
        print('{}')
        return
    wan = default_wan() or 'eth0'
    proc = subprocess.run(
        ['ip', '-6', '-o', 'addr', 'show', 'dev', wan, 'up'],
        capture_output=True, text=True, check=False,
    )
    global_pick = None
    link_pick = None
    for line in proc.stdout.splitlines():
        tokens = line.split()
        if 'inet6' not in tokens:
            continue
        if any(flag in tokens for flag in ('tentative', 'dadfailed', 'deprecated')):
            continue
        idx = tokens.index('inet6')
        if idx + 1 >= len(tokens):
            continue
        cidr = tokens[idx + 1]
        address = cidr.split('/', 1)[0]
        scope = tokens[tokens.index('scope') + 1] if 'scope' in tokens and tokens.index('scope') + 1 < len(tokens) else ''
        if scope == 'global' and global_pick is None:
            global_pick = {'scope': 'global', 'address': address, 'cidr': cidr, 'wan': wan}
        elif scope == 'link' and address.lower().startswith('fe80:') and link_pick is None:
            link_pick = {'scope': 'link', 'address': address, 'cidr': cidr, 'wan': wan}
    print(json.dumps(global_pick or link_pick or {}, sort_keys=True))


def cmd_setup_ipv6(cidr):
    wan = default_wan() or 'eth0'
    proc = subprocess.run(['ip', 'addr', 'add', cidr, 'dev', wan, 'nodad'], check=False)
    sys.exit(proc.returncode)


def cmd_toggle(direction, net_mode):
    if direction == 'in':
        env = dict(os.environ, ZT_NET_MODE=net_mode)
        proc = subprocess.run(['/usr/local/bin/zt-net-setup.sh'], env=env, check=False)
        sys.exit(proc.returncode)

    wan = default_wan()
    if not wan:
        print('no default route', file=sys.stderr)
        sys.exit(1)

    # Set ZT_IPT_INTERNAL=1 so zt-iptables does not immediately self-heal our
    # intentional negative-control deletion during peer reachability probing.
    internal_env = dict(os.environ, ZT_IPT_INTERNAL='1')
    has_v6 = os.path.isdir('/proc/sys/net/ipv6')
    cmds = []
    for proto, comment in (('tcp', 'zt: host only'), ('udp', 'zt: host only udp')):
        v4_cmd = [
            'iptables', '-t', 'filter', '-D', 'ZT-INPUT', '-i', wan,
            '-p', proto, '-m', 'comment', '--comment', comment, '-j', 'DROP',
        ]
        cmds.append(v4_cmd)
        if has_v6:
            v6_cmd = [
                'ip6tables', '-t', 'filter', '-D', 'ZT-INPUT', '-i', wan,
                '-p', proto, '-m', 'comment', '--comment', comment, '-j', 'DROP',
            ]
            cmds.append(v6_cmd)

    for cmd in cmds:
        proc = subprocess.run(cmd, env=internal_env, check=False)
        if proc.returncode != 0:
            sys.exit(proc.returncode)


def main():
    action = sys.argv[1]
    if action == 'probe':
        cmd_probe(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    elif action == 'guest-ipv6':
        cmd_guest_ipv6()
    elif action == 'setup-ipv6':
        cmd_setup_ipv6(sys.argv[2])
    elif action == 'toggle':
        cmd_toggle(sys.argv[2], sys.argv[3])
    else:
        sys.exit(f'unknown action: {action}')


if __name__ == '__main__':
    main()
