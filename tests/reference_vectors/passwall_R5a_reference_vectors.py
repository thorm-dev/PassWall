#!/usr/bin/env python3
"""Offline fixture generator, exclusively for public, synthetic test data.
NOT production cryptography. No PassWall code or libsodium calls. No tests run.
Dependencies on the reference host: argon2-cffi 25.1.0, cryptography 46.0.4.
Usage: python3 passwall_R5a_reference_vectors.py > passwall_R5a_reference_vectors.json
"""
import hashlib
import json
import struct
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def le32(n): return struct.pack('<I', n)
def le64(n): return struct.pack('<Q', n)
def seq(start, count): return bytes(range(start, start + count))
def sha512(m): return hashlib.sha512(m).digest()
def leint(b): return int.from_bytes(b, 'little')
def hchacha(k, nonce16):
    # draft-irtf-cfrg-xchacha-03, section 2.2; no feed-forward addition.
    v = list(struct.unpack('<16I', b'expand 32-byte k' + k + nonce16))
    def rot(x, n): return ((x << n) | (x >> (32-n))) & 0xffffffff
    def quarter(a,b,c,d):
        v[a] = (v[a] + v[b]) & 0xffffffff; v[d] = rot(v[d] ^ v[a],16)
        v[c] = (v[c] + v[d]) & 0xffffffff; v[b] = rot(v[b] ^ v[c],12)
        v[a] = (v[a] + v[b]) & 0xffffffff; v[d] = rot(v[d] ^ v[a],8)
        v[c] = (v[c] + v[d]) & 0xffffffff; v[b] = rot(v[b] ^ v[c],7)
    for _ in range(10):
        for a,b,c,d in [(0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),
                        (0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)]:
            quarter(a,b,c,d)
    return struct.pack('<8I', *(v[:4]+v[12:]))


def xseal(key, nonce, aad, msg):
    sub = hchacha(key, nonce[:16])
    return ChaCha20Poly1305(sub).encrypt(b'\0'*4+nonce[16:], msg, aad)


# RFC 8032 section 5.1, deliberately straightforward affine arithmetic,
# not constant-time. Never use with real secret material.
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, -1, P)) % P
B = (15112221349535400772501151409588531511454012693041857206046113283949847762202,
     46316835694926478169428394003475163141307993866256225615783033603165251855960)
DOM2 = b'SigEd25519 no Ed25519 collisions' + b'\x01\x00'


def add(a,b):
    x,y = a; u,v = b
    q = D*x*u*y*v % P
    return ((x*v+y*u)*pow((1+q)%P,-1,P)%P,
            (y*v+x*u)*pow((1-q)%P,-1,P)%P)


def mulbase(n):
    q, r = B, (0,1)
    while n:
        if n & 1: r = add(r,q)
        q = add(q,q)
        n >>= 1
    return r


def encpoint(p):
    x,y = p
    return (y | ((x & 1)<<255)).to_bytes(32,'little')


def signing_material(seed):
    h = sha512(seed)
    a = bytearray(h[:32]); a[0] &= 248; a[31] &= 63; a[31] |= 64
    s = leint(a)
    return s,h[32:],encpoint(mulbase(s))


def signph(seed, message):
    s,prefix,pub = signing_material(seed)
    ph = sha512(message)
    r = leint(sha512(DOM2+prefix+ph)) % L
    R = encpoint(mulbase(r))
    k = leint(sha512(DOM2+R+pub+ph)) % L
    return R + ((r+k*s)%L).to_bytes(32,'little')


def kdf(dek, ident):
    return hashlib.blake2b(b'', digest_size=32, key=dek,
                           salt=le64(ident)+bytes(8),
                           person=b'PWV2KEYS'+bytes(8)).digest()


def jsonify(v):
    if isinstance(v, bytes): return v.hex()
    if isinstance(v, dict): return {k:jsonify(x) for k,x in v.items()}
    if isinstance(v, (list,tuple)): return [jsonify(x) for x in v]
    return v


def generate():
    dek = seq(0,32)
    vault = seq(0x20,16)
    salt = seq(0x30,16)
    wrap_nonce = seq(0x40,24)
    master = 'PassWall test V2 — maître fictif '.encode('utf-8')
    ops, mem = 3, 268435456
    # libsodium crypto_pwhash Argon2id13: p=1, memory in KiB, t=opslimit.
    kek = hash_secret_raw(master,salt,time_cost=ops,memory_cost=mem//1024,
                          parallelism=1,hash_len=32,type=Type.ID,version=19)
    wrap_aad = vault+le32(2)+b'PassWall-DEK-wrap-v2'
    wrapped = xseal(kek,wrap_nonce,wrap_aad,dek)
    kenc,kmac,seed = (kdf(dek,i) for i in (1,2,3))
    pub = signing_material(seed)[2]
    buckets = [256,512,1024,2048,4096,8192,16384]
    def entry(eid,nonce,fields):
        values = [x.encode('utf-8') for x in fields]
        plain = b'PWC2'+b''.join(le32(len(x)) for x in values)+b''.join(values)
        bucket = next(b for b in buckets if b>=len(plain))
        padded = plain+bytes(bucket-len(plain))
        aad = vault+eid+le32(2)+b'PW-ENTRY-ENC-v2\0'
        ct = xseal(kenc,nonce,aad,padded)
        return {'entry_id':eid,'entry_version':2,'nonce':nonce,'fields_utf8':values,
                'field_lengths':list(map(len,values)),'logical_size':len(plain),
                'pwc2':plain,'padded_size':bucket,'padded_plaintext':padded,
                'aad':aad,'ciphertext_and_tag':ct,'ciphertext_size':len(ct),'tag':ct[-16:]}
    # Insertion order intentionally opposite to canonical binary ordering.
    a = entry(seq(0x90,16),seq(0x60,24),['Café','https://example.test/','élève',' secret ☃ ','note'])
    b = entry(seq(0x10,16),seq(0x78,24),['B','','u','p','x'*230])
    def state(sid, entries):
        hdr = b'PW-V2-CONTENT'+le32(2)+le32(1)+vault+sid+salt+le64(ops)+le64(mem)+wrap_nonce+wrapped
        records = []
        for e in sorted(entries,key=lambda r:r['entry_id']):
            ct = e['ciphertext_and_tag']
            records.append(b'\x01'+e['entry_id']+le32(2)+e['nonce']+le32(len(ct))+ct)
        c = hdr+b''.join(records)+b'\x00'+le64(len(entries))
        mac = hashlib.blake2b(c,digest_size=32,key=kmac).digest()
        message = b'PW-V2-SIGN'+c+mac
        return {'state_id':sid,'entry_ids_in_insertion_order':[e['entry_id'] for e in entries],
                'entry_ids_in_canonical_order':[e['entry_id'] for e in sorted(entries,key=lambda r:r['entry_id'])],
                'canonical_header':hdr,'canonical_content':c,'canonical_size':len(c),
                'global_mac':mac,'signature_message_sha512':sha512(message),'signature':signph(seed,message)}
    states = {
        'empty_initial':state(seq(0xa0,32),[]),
        'one_entry':state(seq(0xc0,32),[a]),
        'two_entries':state(seq(0xe0,32),[a,b]),
        # Distinct fixed id for an identical logical entry set (empty again).
        'empty_again':state(bytes([0x55])*32,[]),
    }
    # Additional deterministic padding boundary data (valid UTF-8 fields).
    # Notes can contribute at most 1024 scalars, other fields fill larger tiers.
    boundaries = []
    for n in [27,255,256,257,511,512,513,1023,1024,1025,2047,2048,2049,4095,4096,4097,8191,8192,8193,14560]:
        bucket = next(b for b in buckets if b>=n)
        boundaries.append({'logical_size':n,'padded_size':bucket,'ciphertext_size':bucket+16})
    return jsonify({'status':'candidate_expected_values_not_tested','format_version':2,
        'notice':'Entirely fictitious public inputs; fixed keys and nonces are forbidden in production. No runtime tests performed.',
        'methods':{'kdf':'Python hashlib BLAKE2b with explicit salt and personalization',
                   'argon2id':'argon2-cffi, version 19, parallelism 1, memory KiB',
                   'aead':'HChaCha20 in Python, cryptography ChaCha20Poly1305 (IETF)',
                   'signature':'RFC 8032 Ed25519ph, context empty, affine reference arithmetic',
                   'mac':'Python hashlib BLAKE2b with native 32-byte digest'},
        'references':['https://doc.libsodium.org/key_derivation','https://www.rfc-editor.org/rfc/rfc8032.html',
                      'https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03',
                      'https://www.rfc-editor.org/rfc/rfc7693.html'],
        'inputs':{'dek':dek,'master_utf8':master,'vault_id':vault,'salt':salt,'operations':ops,'memory_bytes':mem,
                  'wrap_nonce':wrap_nonce,'argon2_parallelism':1,'argon2_version':19,'kdf_context':b'PWV2KEYS'},
        'derived':{'kek':kek,'kenc':kenc,'kmac':kmac,'ed25519_seed':seed,'ed25519_public_key':pub,
                   'ed25519_libsodium_secret_key_layout':seed+pub,'wrap_aad':wrap_aad,'wrapped_dek':wrapped},
        'entries':{'A':a,'B':b},'states':states,'padding_size_boundaries':boundaries})

if __name__ == '__main__':
    print(json.dumps(generate(),indent=2,ensure_ascii=True))
