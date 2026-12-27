#! /usr/bin/env python3
#
# Parse the trace of RFC 8448 ("Example Handshake Traces for TLS 1.3")
# into (step, field, bytes) entries.
#
#   rfc8448.py rfc8448.txt --list          print the steps and fields
#   rfc8448.py rfc8448.txt --header OUT.h  write the C test vectors
#
# Only the "Simple 1-RTT Handshake" (section 3) is used for now.

import re
import sys

STEP = re.compile(r'^   \{(client|server)\}  (.*?):?\s*$')
FIELD = re.compile(r'^      ([A-Za-z][A-Za-z0-9 _-]*?)(?: \((\d+) octets\))?:\s+(.*)$')
HEX = re.compile(r'^(?:[0-9a-f]{2}\s*)+$')


def section_lines(text, start, end):
    lines = text.splitlines()
    out, inside = [], False
    for ln in lines:
        if ln.startswith(start):
            inside = True
            continue
        if inside and ln.startswith(end):
            break
        if inside:
            # Drop page headers/footers and form feeds.
            if ln.startswith('RFC 8448') or ln.startswith('Thomson') or '\f' in ln:
                continue
            out.append(ln)
    return out


def parse(lines):
    entries = []
    step = None
    cur = None
    for ln in lines:
        m = STEP.match(ln)
        if m:
            step = (m.group(1), m.group(2))
            cur = None
            continue
        m = FIELD.match(ln)
        if m and step is not None:
            rest = m.group(3).strip()
            if HEX.match(rest):
                cur = [step, m.group(1), int(m.group(2) or 0), rest.split()]
                entries.append(cur)
            else:
                cur = None
            continue
        s = ln.strip()
        if cur is not None and s and HEX.match(s) and ln.startswith('         '):
            cur[3].extend(s.split())
            continue
        if s:
            cur = None
    for e in entries:
        if e[2] and e[2] != len(e[3]):
            raise SystemExit('length mismatch in %r %r: %d != %d'
                             % (e[0], e[1], e[2], len(e[3])))
    return [(e[0][0], e[0][1], e[1], bytes(int(b, 16) for b in e[3]))
            for e in entries]


# (C name, who, step, field, occurrence of that (who, step, field))
VECTORS = [
    ('client_x25519_priv', 'client', 'create an ephemeral x25519 key pair', 'private key', 0),
    ('client_x25519_pub', 'client', 'create an ephemeral x25519 key pair', 'public key', 0),
    ('server_x25519_pub', 'server', 'create an ephemeral x25519 key pair', 'public key', 0),
    ('msg_client_hello', 'client', 'construct a ClientHello handshake message', 'ClientHello', 0),
    ('msg_server_hello', 'server', 'construct a ServerHello handshake message', 'ServerHello', 0),
    ('msg_encrypted_extensions', 'server', 'construct an EncryptedExtensions handshake message', 'EncryptedExtensions', 0),
    ('msg_certificate', 'server', 'construct a Certificate handshake message', 'Certificate', 0),
    ('msg_certificate_verify', 'server', 'construct a CertificateVerify handshake message', 'CertificateVerify', 0),
    ('msg_server_finished', 'server', 'construct a Finished handshake message', 'Finished', 0),
    ('msg_client_finished', 'client', 'construct a Finished handshake message', 'Finished', 0),
    ('msg_new_session_ticket', 'server', 'construct a NewSessionTicket handshake message', 'NewSessionTicket', 0),
    ('early_secret', 'server', 'extract secret "early"', 'secret', 0),
    ('ecdhe_shared', 'server', 'extract secret "handshake"', 'IKM', 0),
    ('derived_for_handshake', 'server', 'derive secret for handshake "tls13 derived"', 'expanded', 0),
    ('handshake_secret', 'server', 'extract secret "handshake"', 'secret', 0),
    ('c_hs_traffic', 'server', 'derive secret "tls13 c hs traffic"', 'expanded', 0),
    ('s_hs_traffic', 'server', 'derive secret "tls13 s hs traffic"', 'expanded', 0),
    ('derived_for_master', 'server', 'derive secret for master "tls13 derived"', 'expanded', 0),
    ('master_secret', 'server', 'extract secret "master"', 'secret', 0),
    ('s_hs_key', 'server', 'derive write traffic keys for handshake data', 'key expanded', 0),
    ('s_hs_iv', 'server', 'derive write traffic keys for handshake data', 'iv expanded', 0),
    ('c_hs_key', 'server', 'derive read traffic keys for handshake data', 'key expanded', 0),
    ('c_hs_iv', 'server', 'derive read traffic keys for handshake data', 'iv expanded', 0),
    ('s_finished_key', 'server', 'calculate finished "tls13 finished"', 'expanded', 0),
    ('s_verify_data', 'server', 'calculate finished "tls13 finished"', 'finished', 0),
    ('c_finished_key', 'client', 'calculate finished "tls13 finished"', 'expanded', 0),
    ('c_verify_data', 'client', 'calculate finished "tls13 finished"', 'finished', 0),
    ('c_ap_traffic', 'server', 'derive secret "tls13 c ap traffic"', 'expanded', 0),
    ('s_ap_traffic', 'server', 'derive secret "tls13 s ap traffic"', 'expanded', 0),
    ('exp_master', 'server', 'derive secret "tls13 exp master"', 'expanded', 0),
    ('res_master', 'client', 'derive secret "tls13 res master"', 'expanded', 0),
    ('s_ap_key', 'server', 'derive write traffic keys for application data', 'key expanded', 0),
    ('s_ap_iv', 'server', 'derive write traffic keys for application data', 'iv expanded', 0),
    ('c_ap_key', 'client', 'derive write traffic keys for application data', 'key expanded', 0),
    ('c_ap_iv', 'client', 'derive write traffic keys for application data', 'iv expanded', 0),
    ('rec_client_hello', 'client', 'send handshake record', 'complete record', 0),
    ('rec_server_hello', 'server', 'send handshake record', 'complete record', 0),
    ('pld_server_hs', 'server', 'send handshake record', 'payload', 1),
    ('rec_server_hs', 'server', 'send handshake record', 'complete record', 1),
    ('pld_client_finished', 'client', 'send handshake record', 'payload', 1),
    ('rec_client_finished', 'client', 'send handshake record', 'complete record', 1),
    ('pld_server_nst', 'server', 'send handshake record', 'payload', 2),
    ('rec_server_nst', 'server', 'send handshake record', 'complete record', 2),
    ('pld_client_app', 'client', 'send application_data record', 'payload', 0),
    ('rec_client_app', 'client', 'send application_data record', 'complete record', 0),
    ('pld_server_app', 'server', 'send application_data record', 'payload', 0),
    ('rec_server_app', 'server', 'send application_data record', 'complete record', 0),
    ('pld_client_alert', 'client', 'send alert record', 'payload', 0),
    ('rec_client_alert', 'client', 'send alert record', 'complete record', 0),
    ('pld_server_alert', 'server', 'send alert record', 'payload', 0),
    ('rec_server_alert', 'server', 'send alert record', 'complete record', 0),
]


def find(entries, who, step, field, occ):
    found = [e[3] for e in entries if e[0] == who and e[1] == step and e[2] == field]
    if len(found) <= occ:
        raise SystemExit('vector not found: {%s} %s | %s [%d]' % (who, step, field, occ))
    return found[occ]


def write_header(entries, path):
    out = []
    out.append('/*')
    out.append(' * TLS 1.3 test vectors from RFC 8448, section 3 (Simple 1-RTT')
    out.append(' * Handshake). GENERATED by tools/tls13/rfc8448.py, do not edit.')
    out.append(' *')
    out.append(' * Copyright (c) 2019 IETF Trust and the persons identified as authors')
    out.append(' * of the code. All rights reserved.')
    out.append(' *')
    out.append(' * Redistribution and use in source and binary forms, with or without')
    out.append(' * modification, is permitted pursuant to, and subject to the license')
    out.append(' * terms contained in, the Revised BSD License set forth in Section 4.c')
    out.append(' * of the IETF Trust\'s Legal Provisions Relating to IETF Documents')
    out.append(' * (https://trustee.ietf.org/license-info).')
    out.append(' */')
    out.append('')
    for name, who, step, field, occ in VECTORS:
        data = find(entries, who, step, field, occ)
        out.append('/* {%s} %s: %s */' % (who, step, field))
        out.append('static const unsigned char rfc8448_%s[%d] = {' % (name, len(data)))
        for i in range(0, len(data), 12):
            out.append('\t' + ' '.join('0x%02X,' % b for b in data[i:i + 12]))
        out.append('};')
        out.append('')
    with open(path, 'w', encoding='ascii') as f:
        f.write('\n'.join(out))


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    with open(sys.argv[1], encoding='ascii', errors='replace') as f:
        text = f.read()
    lines = section_lines(text, '3.  Simple 1-RTT Handshake',
                          '4.  Resumed 0-RTT Handshake')
    entries = parse(lines)
    if sys.argv[2] == '--list':
        for i, (who, step, field, data) in enumerate(entries):
            print('%3d {%s} %s | %s (%d)' % (i, who, step, field, len(data)))
        return
    if sys.argv[2] == '--header' and len(sys.argv) == 4:
        write_header(entries, sys.argv[3])
        return
    raise SystemExit('unknown option')


main()
