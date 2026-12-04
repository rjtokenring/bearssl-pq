#! /usr/bin/env python3
#
# Build the initial corpora for the non-TLS harnesses from the test
# vectors and samples in the repository (TLS seeds come from gen_seeds).
# Uses only the Python standard library, plus the 'openssl' command for
# a few signature seeds (skipped if it is not available).
#
# Usage: mkseeds.py <repo_root> <corpus_dir>

import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys

root, out = sys.argv[1], sys.argv[2]


def put(harness, name, data):
    d = os.path.join(out, harness)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), 'wb') as f:
        f.write(data)


def rd(path):
    with open(os.path.join(root, path), 'rb') as f:
        return f.read()


def pem_objects(text):
    for m in re.finditer(rb'-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)'
                         rb'-----END \1-----', text, re.S):
        yield m.group(1).decode(), base64.b64decode(m.group(2))


def l2(b):
    return len(b).to_bytes(2, 'big') + b


have_openssl = shutil.which('openssl') is not None


# --- x509: single certificates, test chains, sample chains -------------
x509dir = os.path.join(root, 'test', 'x509')
certs = {}
for fn in sorted(os.listdir(x509dir)):
    if fn.endswith('.crt'):
        certs[fn] = rd(os.path.join('test', 'x509', fn))
        put('x509', 'single-' + fn, b'\x00' + l2(certs[fn]))
for i, chain in enumerate([['ee.crt', 'ica2.crt', 'ica1.crt'],
                           ['ee-p256.crt', 'ica2-p256.crt', 'ica1-p256.crt'],
                           ['ee-names.crt', 'ica2.crt', 'ica1.crt']]):
    if all(c in certs for c in chain):
        body = b''.join(l2(certs[c]) for c in chain)
        put('x509', 'chain%d' % i, b'\x00' + body)
        put('x509', 'chain%d-chunk1' % i, b'\x01' + body)
for kind in ('rsa', 'ec'):
    ders = [d for _, d in pem_objects(rd('samples/cert-ee-%s.pem' % kind))]
    ders += [d for _, d in pem_objects(rd('samples/cert-ica-%s.pem' % kind))]
    body = b''.join(l2(d) for d in ders)
    put('x509', 'sample-' + kind, b'\x00' + body)
    put('x509', 'sample-%s-chunk7' % kind, b'\x05' + body)

# --- pem -----------------------------------------------------------------
for fn in sorted(os.listdir(os.path.join(root, 'samples'))):
    if fn.endswith('.pem'):
        data = rd(os.path.join('samples', fn))
        put('pem', fn, b'\x40' + data)
        put('pem', fn + '-chunk5', b'\x04' + data)
        put('pem', fn + '-crlf', b'\x40' + data.replace(b'\n', b'\r\n'))

# --- skey ----------------------------------------------------------------
for fn in ('key-ee-rsa.pem', 'key-ee-ec.pem', 'key-root-rsa.pem',
           'key-ica-ec.pem'):
    for name, der in pem_objects(rd(os.path.join('samples', fn))):
        put('skey', fn + '.der', b'\x80' + der)
        put('skey', fn + '.der-chunk3', b'\x02' + der)
    if have_openssl:
        p8 = subprocess.run(['openssl', 'pkcs8', '-topk8', '-nocrypt',
                             '-outform', 'DER', '-in',
                             os.path.join(root, 'samples', fn)],
                            capture_output=True, check=True).stdout
        put('skey', fn + '.p8', b'\x80' + p8)

# --- record --------------------------------------------------------------
for cfg in range(14):
    # Round-trip mode with a few plaintext sizes and record types.
    rt = bytes([16 | cfg])
    for t, n in ((3, 0), (1, 1), (2, 17), (3, 300), (0x83, 40)):
        rt += bytes([t]) + n.to_bytes(2, 'big') + (bytes(range(256)) * 2)[:n]
    put('record', 'rt-%02d' % cfg, rt)
    # Raw mode: lengths around the block/MAC/tag boundaries.
    raw = bytes([cfg])
    for n in (0, 1, 8, 16, 24, 32, 37, 48, 64, 80, 97):
        raw += b'\x17' + n.to_bytes(2, 'big') + bytes(n)
    put('record', 'raw-%02d' % cfg, raw)

print('seeds written to', out)
