"""Immutable Squid explicit CONNECT configuration, no TLS interception.

Squid performs DNS/connect parsing; kernel UID guard independently enforces
resolved-address ceilings for every packet, including established sessions.
UID identifies a sandbox process, NEVER the guest: ingress identity is the TAP.
"""
import ipaddress
from fireactions_policy.compiler import NONPUBLIC, _domain


def render(host, port, profile, resolver, directory, log_fd=None):
    ipaddress.IPv4Address(host)
    ipaddress.IPv4Address(resolver)
    if port not in (3128, 3129):
        raise ValueError('fixed listener')
    allow, deny = [], []
    for source, target in ((profile['allow'], allow), (profile['deny'], deny)):
        for name, mode in source:
            _domain(name)
            if mode == 'exact':
                # -n prohibits IP-literal reverse DNS matching. An exact name
                # never implicitly permits subdomains.
                target.append(name)
            elif mode == 'subdomains-only':
                target.append('.' + name)
            else:
                raise ValueError('match mode')
    lines = ['logformat runtime %>rm %ru %Ss %>Hs', f'http_port {host}:{port}', 'workers 1', 'visible_hostname fireactions',
             'pid_filename none',
             'cache deny all', 'cache_mem 8 MB', 'maximum_object_size 0 KB',
             ('access_log stdio:/dev/null' if log_fd is None else f'access_log stdio:/proc/self/fd/{log_fd} runtime'), 'cache_log /dev/null', 'cache_store_log none',
             'logfile_rotate 0', 'shutdown_lifetime 0 seconds',
             'connect_timeout 5 seconds', 'request_timeout 5 seconds',
             'read_timeout 30 seconds', 'client_lifetime 1 hours',
             'request_header_max_size 8 KB', 'request_body_max_size 0 KB',
             'max_filedescriptors 128', 'pconn_lifetime 5 seconds',
             'forwarded_for delete', 'via off', 'icp_port 0', 'htcp_port 0',
             f'dns_nameservers {resolver}', 'hosts_file /dev/null',
             'positive_dns_ttl 5 seconds', 'negative_dns_ttl 1 seconds',
             'acl method_ok method CONNECT', 'acl port_ok port 443',
             # Check Squid's parsed/canonicalized authority, explicit :443,
             # no IPs/userinfo/percent escapes/non-ASCII names. Squid may
             # normalize case/trailing dots before ACL evaluation; this is not
             # a claim of rejecting every noncanonical raw wire spelling.
             r'acl canonical url_regex ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.[a-z]([a-z0-9-]*[a-z0-9])?:443$',
             'acl sessions maxconn 32',
             'http_access deny !method_ok', 'http_access deny !port_ok',
             'http_access deny !canonical', 'http_access deny sessions',
             'acl private dst ' + ' '.join(str(n) for n in NONPUBLIC) + ' ::/0',
             'http_access deny private']
    if profile['deny_cidrs']:
        lines += ['acl extra_private dst ' + ' '.join(profile['deny_cidrs']), 'http_access deny extra_private']
    if deny:
        lines += ['acl denied dstdomain -n ' + ' '.join(deny), 'http_access deny denied']
    # Squid .example matches apex too. Explicitly exclude every apex for
    # subdomains-only unless another exact allow includes it.
    exact = {x[0] for x in profile['allow'] if x[1] == 'exact'}
    apex = sorted({x[0] for x in profile['allow'] if x[1] == 'subdomains-only'} - exact)
    if apex:
        lines += ['acl excluded_apex dstdomain -n ' + ' '.join(apex), 'http_access deny excluded_apex']
    if allow:
        lines += ['acl allowed dstdomain -n ' + ' '.join(allow), 'http_access allow allowed']
    return '\n'.join(lines + ['http_access deny all', ''])
