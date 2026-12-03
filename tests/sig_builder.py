"""Builds PE files carrying a structurally valid (but cryptographically meaningless) Authenticode
signature, for tests. The Authenticode hash here is computed with HARD-CODED offsets from this
module's own layout, independently of analyzers/signature.py, so the two cannot share a bug."""

import datetime
import hashlib
import struct

UTC = datetime.timezone.utc
FILE_ALIGN = 0x200


# ---------------------------------------------------------------- DER encoder
def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        head = bytes([tag, n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([tag, 0x80 | len(raw)]) + raw
    return head + content


def ber(tag, content):
    return bytes([tag, 0x80]) + content + b"\x00\x00"        # indefinite length


def seq(*items):
    return tlv(0x30, b"".join(items))


def setof(*items):
    return tlv(0x31, b"".join(items))


def oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, bytes(body))


def integer(value):
    raw = value.to_bytes(max((value.bit_length() + 8) // 8, 1), "big")
    return tlv(0x02, raw)


def utf8(text):
    return tlv(0x0C, text.encode("utf-8"))


def utctime(moment):
    return tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode())


def gentime(moment):
    return tlv(0x18, moment.strftime("%Y%m%d%H%M%SZ").encode())


NULL = tlv(0x05, b"")


def name(cn=None, org=None, country="US"):
    rdns = [setof(seq(oid("2.5.4.6"), tlv(0x13, country.encode())))]
    if org:
        rdns.append(setof(seq(oid("2.5.4.10"), utf8(org))))
    if cn:
        rdns.append(setof(seq(oid("2.5.4.3"), utf8(cn))))
    return seq(*rdns)


def certificate(subject, issuer, serial, not_before, not_after, use_gentime=False):
    stamp = gentime if use_gentime else utctime
    tbs = seq(
        tlv(0xA0, integer(2)), integer(serial), seq(oid("1.2.840.113549.1.1.11"), NULL), issuer,
        seq(stamp(not_before), stamp(not_after)), subject,
        seq(seq(oid("1.2.840.113549.1.1.1"), NULL), tlv(0x03, b"\x00" + b"\x01" * 16)),
    )
    return seq(tbs, seq(oid("1.2.840.113549.1.1.11"), NULL), tlv(0x03, b"\x00" + b"\x02" * 16))


DIGEST_OIDS = {"sha1": "1.3.14.3.2.26", "sha256": "2.16.840.1.101.3.4.2.1", "md5": "1.2.840.113549.2.5"}


def pkcs7(algorithm, digest, certs, signer_issuer, signer_serial, countersign=False, nested=False, indefinite=False):
    spc = seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq()), seq(seq(oid(DIGEST_OIDS[algorithm]), NULL), tlv(0x04, digest)))
    encap = seq(oid("1.3.6.1.4.1.311.2.1.4"), tlv(0xA0, spc))
    unauth = []
    if countersign:
        unauth.append(seq(oid("1.2.840.113549.1.9.6"), setof(seq())))
    if nested:
        unauth.append(seq(oid("1.3.6.1.4.1.311.2.4.1"), setof(seq())))
    auth = tlv(0xA0, seq(oid("1.2.840.113549.1.9.5"), setof(utctime(datetime.datetime(2023, 5, 1, tzinfo=UTC)))))
    info = seq(
        integer(1), seq(signer_issuer, integer(signer_serial)), seq(oid(DIGEST_OIDS[algorithm]), NULL), auth,
        seq(oid("1.2.840.113549.1.1.1"), NULL), tlv(0x04, b"\x05" * 32),
        *( [tlv(0xA1, b"".join(unauth))] if unauth else [] ))
    signed = seq(integer(1), setof(seq(oid(DIGEST_OIDS[algorithm]), NULL)), encap,
                 tlv(0xA0, b"".join(certs)), setof(info))
    if indefinite:
        return ber(0x30, oid("1.2.840.113549.1.7.2") + ber(0xA0, ber(0x30, signed[_content_start(signed):])))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, signed))


def _content_start(der):
    return 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)


# ---------------------------------------------------------------- PE with a certificate table
def build_unsigned_pe(sections=(b"\x90" * 600, b"data" * 300), pe64=False, trailing=b""):
    """Returns (bytes, layout) with hard-coded offsets: checksum, certificate-directory entry, headers end."""
    n = len(sections)
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    opt_size = 240 if pe64 else 224
    coff = struct.pack("<HHIIIHH", 0x8664 if pe64 else 0x14C, n, 0x5F000000, 0, 0, opt_size, 0x0022 if pe64 else 0x0102)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if pe64 else 0x10B)
    struct.pack_into("<I", opt, 60, FILE_ALIGN)                       # SizeOfHeaders
    struct.pack_into("<I", opt, 64, 0x12345678)                       # CheckSum (must be excluded from the hash)
    struct.pack_into("<I", opt, 108 if pe64 else 92, 16)              # NumberOfRvaAndSizes
    table, raw_ptr, bodies = b"", FILE_ALIGN, b""
    for i, data in enumerate(sections):
        padded = data + bytes((-len(data)) % FILE_ALIGN)
        table += struct.pack("<8sIIIIIIHHI", b".sec%d" % i, len(data), 0x1000 * (i + 1), len(padded), raw_ptr, 0, 0, 0, 0,
                             0x60000020)
        bodies += padded
        raw_ptr += len(padded)
    head = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + table
    head += bytes(FILE_ALIGN - len(head))
    base = 0x40 + 24
    layout = {"checksum": base + 64, "entry": base + (112 if pe64 else 96) + 32, "headers": FILE_ALIGN,
              "sections_end": FILE_ALIGN + len(bodies)}
    return head + bodies + trailing, layout


def reference_digest(data, layout, algorithm, cert_size):
    """Authenticode hash from first principles, using the known layout of build_unsigned_pe()."""
    ck, entry = layout["checksum"], layout["entry"]
    pieces = [data[:ck], data[ck + 4:entry], data[entry + 8:layout["headers"]],
              data[layout["headers"]:layout["sections_end"]],
              data[layout["sections_end"]:len(data) - cert_size]]
    h = hashlib.new(algorithm)
    for piece in pieces:
        h.update(piece)
    return h.digest()


def sign_pe(subject_cn="Contoso Software Ltd", issuer_cn="Contoso Code Signing CA", org="Contoso Software Ltd",
            not_before=datetime.datetime(2022, 1, 1, tzinfo=UTC), not_after=datetime.datetime(2030, 1, 1, tzinfo=UTC),
            algorithm="sha256", countersign=False, nested=False, pe64=False, trailing=b"", indefinite=False,
            tamper=False, wrong_signer=False, extra_certs=1, gentime_dates=False, blob_override=None):
    """Build an unsigned PE, then append a WIN_CERTIFICATE whose signed digest is the reference Authenticode hash.
    issuer_cn=None makes the signer certificate self-signed."""
    data, layout = build_unsigned_pe(pe64=pe64, trailing=trailing)
    subject = name(cn=subject_cn, org=org)
    issuer = subject if issuer_cn is None else name(cn=issuer_cn, org="Contoso Trust")
    signer = certificate(subject, issuer, 0x0A0B0C, not_before, not_after, use_gentime=gentime_dates)
    certs = [signer]
    for i in range(extra_certs):                                      # the CA / unrelated certificates
        certs.append(certificate(name(cn="Intermediate %d" % i), name(cn="Root %d" % i), 100 + i, not_before, not_after))
    if wrong_signer:
        certs = certs[1:] + certs[:1]
    # the table size does not depend on the digest value, so build once with a placeholder to learn it
    def blob_for(digest):
        return pkcs7(algorithm, digest, certs, issuer, 0x0A0B0C, countersign=countersign, nested=nested,
                     indefinite=indefinite)
    placeholder = blob_for(b"\x00" * hashlib.new(algorithm).digest_size)
    pad = (-(len(placeholder) + 8)) % 8
    cert_size = len(placeholder) + 8 + pad
    body = data                                                       # certificate table sits at the end of the file
    digest = reference_digest(body + b"\x00" * cert_size, layout, algorithm, cert_size)
    if tamper:
        digest = bytes(b ^ 0xFF for b in digest)
    blob = blob_override if blob_override is not None else blob_for(digest)
    entry = struct.pack("<IHH", len(blob) + 8, 0x0200, 0x0002) + blob
    entry += bytes((-len(entry)) % 8)
    assert blob_override is not None or len(entry) == cert_size, (len(entry), cert_size)
    out = bytearray(body + entry)
    struct.pack_into("<II", out, layout["entry"], len(body), len(entry))
    return bytes(out)
