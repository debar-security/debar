#!/usr/bin/env python3
"""Makes the seeds that programs on a Mac and small writers in this file make.

usage: python3 -I cost-search/seed-makers/from_programs.py DIRECTORY

Needs macOS (textutil, sips, clang, bsdtar, zip), xz and qpdf.
"""
import os, sys, struct, zlib, subprocess, shutil, lzma, gzip, io, zipfile, time, binascii, base64, wave, tempfile
from email.message import EmailMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
from email.utils import formatdate

if len(sys.argv) != 2:
    sys.exit(__doc__)
OUT = sys.argv[1]
WORK = tempfile.mkdtemp(prefix='seed-makers-')
ENV = dict(os.environ, COPYFILE_DISABLE='1')
DATE = 'Tue, 01 Dec 2026 10:00:00 +0000'

def put(fmt, name, data):
    d = os.path.join(OUT, fmt); os.makedirs(d, exist_ok=True)
    mode = 'wb' if isinstance(data, (bytes, bytearray)) else 'w'
    with open(os.path.join(d, name), mode) as f: f.write(data)

def sh(*a, **k):
    return subprocess.run(a, check=True, env=ENV, capture_output=True, **k)

def slurp(p):
    return open(p, 'rb').read()

TEXT = b"Quarterly notes\n\nThe team met on Monday to review the plan.\nAction items:\n  - update the schedule\n  - send the report to finance\n  - book the room for Friday\n"
CSV = b"id,name,amount\n1,alpha,10.50\n2,beta,7.25\n3,gamma,0.99\n4,delta,120.00\n"
CSRC = b'#include <stdio.h>\n\nint main(void) {\n    printf("hello, world\\n");\n    return 0;\n}\n'

def lcg(n, seed=12345):
    out = bytearray()
    for _ in range(n):
        seed = (seed * 1103515245 + 12345) & 0x7fffffff
        out.append((seed >> 16) & 0xff)
    return bytes(out)

# a small tree of files for the archivers
tree = os.path.join(WORK, 'tree')
os.makedirs(tree + '/docs'); os.makedirs(tree + '/src')
open(tree + '/docs/notes.txt', 'wb').write(TEXT)
open(tree + '/data.csv', 'wb').write(CSV)
open(tree + '/src/main.c', 'wb').write(CSRC)
open(tree + '/blob.bin', 'wb').write(lcg(300))
MADE_AT = 1796079600
for at, folders, names in os.walk(tree):
    for name in folders + names + ['.']:
        os.utime(os.path.join(at, name), (MADE_AT, MADE_AT))
OWNED_BY_NOBODY = ['--uid', '0', '--gid', '0', '--uname', 'user', '--gname', 'user']

def archivers():
    # zip: the Info-ZIP program, deflated and stored
    for name, flags in [('info_zip_deflated.zip', []), ('info_zip_stored.zip', ['-0'])]:
        p = os.path.join(WORK, name)
        subprocess.run(['zip', '-X', '-q', '-r', p] + flags + ['.'], cwd=tree, check=True, env=ENV)
        put('zip', name, slurp(p))
    # python zipfile: one deflated, one stored, a comment and a directory entry
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        z.writestr(zipfile.ZipInfo('docs/', (2026, 12, 1, 10, 0, 0)), b'')
        z.writestr(zipfile.ZipInfo('docs/notes.txt', (2026, 12, 1, 10, 0, 0)), TEXT, zipfile.ZIP_DEFLATED)
        z.writestr(zipfile.ZipInfo('data.csv', (2026, 12, 1, 10, 0, 0)), CSV, zipfile.ZIP_STORED)
        z.comment = b'seed archive'
    put('zip', 'python_zipfile_with_comment.zip', b.getvalue())
    # gzip
    p = os.path.join(WORK, 'notes.txt'); open(p, 'wb').write(TEXT)
    os.utime(p, (MADE_AT, MADE_AT)); sh('gzip', '-k', '-n', '-f', p); put('gzip', 'gzip_tool_notes.txt.gz', slurp(p + '.gz'))
    sh('gzip', '-k', '-f', '-9', p); put('gzip', 'gzip_tool_with_name.txt.gz', slurp(p + '.gz'))
    b = io.BytesIO()
    with gzip.GzipFile(filename='data.csv', mode='wb', fileobj=b, mtime=1764583200) as g: g.write(CSV)
    put('gzip', 'python_gzip_data.csv.gz', b.getvalue())
    # tar.gz made by tar
    sh('tar', *OWNED_BY_NOBODY, '-czf', os.path.join(WORK, 'x.tgz'), '-C', tree, 'docs', 'data.csv'); put('gzip', 'tar_inside.tar.gz', slurp(WORK + '/x.tgz'))
    # bzip2
    sh('bzip2', '-k', '-f', p); put('bzip2', 'bzip2_tool_notes.txt.bz2', slurp(p + '.bz2'))
    sh('tar', *OWNED_BY_NOBODY, '-cjf', WORK + '/x.tbz', '-C', tree, 'docs', 'data.csv'); put('bzip2', 'tar_inside.tar.bz2', slurp(WORK + '/x.tbz'))
    # xz
    sh('xz', '-k', '-f', '-C', 'crc32', p); put('xz', 'xz_tool_crc32.txt.xz', slurp(p + '.xz'))
    os.remove(p + '.xz'); sh('xz', '-k', '-f', '-C', 'crc64', p); put('xz', 'xz_tool_crc64.txt.xz', slurp(p + '.xz'))
    # tar variants (libarchive bsdtar)
    for fmt in ['ustar', 'gnutar', 'v7tar']:
        q = os.path.join(WORK, fmt + '.tar')
        subprocess.run(['bsdtar', *OWNED_BY_NOBODY, '--format', fmt, '-b', '1', '-cf', q, 'docs', 'data.csv', 'src'], cwd=tree, check=True, env=ENV)
        put('tar', f'bsdtar_{fmt}.tar', slurp(q))
    # cpio variants
    for fmt, nm in [('newc', 'newc'), ('odc', 'odc'), ('cpio', 'odc_default'), ('bin', 'binary')]:
        q = os.path.join(WORK, nm + '.cpio')
        r = subprocess.run(['bsdtar', *OWNED_BY_NOBODY, '--format', fmt, '-b', '1', '-cf', q, 'docs', 'data.csv'], cwd=tree, env=ENV, capture_output=True)
        if r.returncode == 0 and os.path.exists(q): put('cpio', f'bsdtar_{nm}.cpio', slurp(q))
    # 7z and xar from libarchive
    q = WORK + '/x.7z'
    subprocess.run(['bsdtar', *OWNED_BY_NOBODY, '--format', '7zip', '-cf', q, 'docs', 'data.csv', 'src'], cwd=tree, check=True, env=ENV)
    put('7z', 'bsdtar_7zip.7z', slurp(q))
    q = WORK + '/x.xar'
    r = subprocess.run(['bsdtar', *OWNED_BY_NOBODY, '--format', 'xar', '-cf', q, 'docs', 'data.csv'], cwd=tree, env=ENV, capture_output=True)
    if r.returncode == 0: put('others', 'bsdtar_xar.xar', slurp(q))
    q = WORK + '/x2.zip'
    subprocess.run(['bsdtar', *OWNED_BY_NOBODY, '--format', 'zip', '-cf', q, 'docs', 'data.csv'], cwd=tree, check=True, env=ENV)
    put('zip', 'bsdtar_zip.zip', slurp(q))

def macho():
    src = os.path.join(WORK, 'hello.c'); open(src, 'wb').write(CSRC)
    d = 'macho'
    sh('clang', '-Os', '-arch', 'arm64', '-o', WORK + '/hello_arm64', src)
    sh('clang', '-Os', '-arch', 'x86_64', '-o', WORK + '/hello_x86_64', src)
    fs = os.path.join(WORK, 'seed_static.c'); open(fs, 'w').write('static const char banner[] = "seed program";\nint main(void) { return (int)sizeof(banner); }\n')
    for a in ['arm64', 'x86_64']:
        sh('clang', '-Os', '-nostdlib', '-static', '-Wl,-e,_main', '-arch', a, '-o', WORK + '/static_' + a, fs)
    sh('lipo', '-create', WORK + '/static_arm64', WORK + '/static_x86_64', '-output', WORK + '/static_universal')
    put('mach_o_universal', 'static_arm64_x86_64.universal', slurp(WORK + '/static_universal'))
    put('executable', 'hello_arm64.macho', slurp(WORK + '/hello_arm64'))
    put('executable', 'hello_x86_64.macho', slurp(WORK + '/hello_x86_64'))
    r = subprocess.run(['clang', '--target=x86_64-linux-gnu', '-Os', '-c', '-o', WORK + '/hello_linux.o', src], env=ENV, capture_output=True)
    if r.returncode == 0: put('executable', 'hello_x86_64_linux.o', slurp(WORK + '/hello_linux.o'))
    r = subprocess.run(['clang', '-Os', '-c', '-o', WORK + '/hello.o', src], env=ENV, capture_output=True)
    if r.returncode == 0: put('executable', 'hello_arm64.o.macho', slurp(WORK + '/hello.o'))

def u16(x): return struct.pack('<H', x)
def u32(x): return struct.pack('<I', x)
def u64(x): return struct.pack('<Q', x)
def align(n, a): return (n + a - 1) // a * a
def pad(b, a, fill=b'\0'): return b + fill * (align(len(b), a) - len(b))

def elf():
    code = bytes([0xb8, 60, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05])  # exit(0)
    msg = b'seed elf\n'
    base = 0x400000
    ehdr_size, phdr_size = 64, 56
    text_off = ehdr_size + 2 * phdr_size
    body = code + msg
    shstr = b'\0.text\0.rodata\0.shstrtab\0'
    shstr_off = text_off + len(body)
    sh_off = align(shstr_off + len(shstr), 8)
    total = sh_off + 4 * 64
    eh = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\0' * 8 + u16(2) + u16(62) + u32(1) + u64(base + text_off) + u64(ehdr_size) + u64(sh_off) + u32(0) + u16(64) + u16(56) + u16(2) + u16(64) + u16(4) + u16(3)
    ph1 = u32(1) + u32(5) + u64(0) + u64(base) + u64(base) + u64(total) + u64(total) + u64(0x1000)
    ph2 = u32(0x6474e551) + u32(6) + u64(0) * 5 + u64(16)
    def sh_(name, typ, flags, addr, off, size, align_):
        return u32(name) + u32(typ) + u64(flags) + u64(addr) + u64(off) + u64(size) + u32(0) + u32(0) + u64(align_) + u64(0)
    shdrs = b'\0' * 64 + sh_(1, 1, 6, base + text_off, text_off, len(code), 16) + sh_(7, 1, 2, base + text_off + len(code), text_off + len(code), len(msg), 1) + sh_(15, 3, 0, 0, shstr_off, len(shstr), 1)
    shdrs = b'\0' * 64 + sh_(1, 1, 6, base + text_off, text_off, len(code), 16) + sh_(7, 1, 2, base + text_off + len(code), text_off + len(code), len(msg), 1) + sh_(15, 3, 0, 0, shstr_off, len(shstr), 1)
    data = eh + ph1 + ph2 + body + shstr
    data = pad(data, 8)
    assert len(data) == sh_off
    data += shdrs
    put('executable', 'minimal_x86_64.elf', data)

# ---- PE writer -------------------------------------------------------------
def utf16(s): return s.encode('utf-16-le')

def ver_block(key, value=b'', vlen=0, children=b'', text=False):
    b = b'\0\0' + u16(vlen) + u16(1 if text else 0) + utf16(key) + b'\0\0'
    b = pad(b, 4) + value
    if children: b = pad(b, 4) + children
    return u16(len(b)) + b[2:]

def version_info(strings, fixed=(1, 2, 3, 4)):
    ffi = u32(0xfeef04bd) + u32(0x10000) + u32(fixed[0] << 16 | fixed[1]) + u32(fixed[2] << 16 | fixed[3]) + u32(fixed[0] << 16 | fixed[1]) + u32(fixed[2] << 16 | fixed[3]) + u32(0x3f) + u32(0) + u32(0x4) + u32(1) + u32(0) + u32(0) + u32(0)
    sv = b''
    for k, v in strings:
        sv += pad(ver_block(k, utf16(v) + b'\0\0', len(v) + 1, text=True), 4)
    table = ver_block('040904b0', b'', 0, sv, text=True)
    sfi = ver_block('StringFileInfo', b'', 0, table, text=True)
    var = ver_block('Translation', u32(0x04b00409), 4)
    vfi = ver_block('VarFileInfo', b'', 0, pad(var, 4), text=True)
    return ver_block('VS_VERSION_INFO', ffi, len(ffi), pad(sfi, 4) + vfi)

def icon_dib(side=16):
    pal = [0x00000000, 0x00ff0000, 0x0000ff00, 0x000000ff, 0x00ffff00, 0x00ffffff] + [0] * 10
    h = u32(40) + u32(side) + u32(side * 2) + u16(1) + u16(4) + u32(0) + u32(0) + u32(0) + u32(0) + u32(16) + u32(0)
    h += b''.join(u32(c) for c in pal)
    rows = b''
    for y in range(side):
        row = bytes(((((x * 2) // 3 + y) % 5 + 1) << 4) | (((x * 2 + 1) // 3 + y) % 5 + 1) for x in range(side // 2))
        rows += row
    flipped = b''.join(rows[i * (side // 2):(i + 1) * (side // 2)] for i in reversed(range(side)))
    mask = b'\0' * (4 * side)
    return h + flipped + mask

def icon_group(ids_and_sizes):
    b = u16(0) + u16(1) + u16(len(ids_and_sizes))
    for i, size in ids_and_sizes:
        b += bytes([16, 16, 16, 0]) + u16(1) + u16(4) + u32(size) + u16(i)
    return b

def resource_tree(items, rva):
    # items: list of (type, id, bytes), sorted by type then id
    types = {}
    for t, i, d in sorted(items, key=lambda x: (x[0], x[1])): types.setdefault(t, []).append((i, d))
    root_size = 16 + 8 * len(types)
    type_dirs = []
    off = root_size
    layout = {}
    for t, names in types.items():
        layout[t] = off; off += 16 + 8 * len(names)
    lang_dirs = {}
    for t, names in types.items():
        for i, d in names:
            lang_dirs[(t, i)] = off; off += 16 + 8
    data_entries = {}
    for t, names in types.items():
        for i, d in names:
            data_entries[(t, i)] = off; off += 16
    blobs = {}
    for t, names in types.items():
        for i, d in names:
            off = align(off, 4); blobs[(t, i)] = off; off += len(d)
    buf = bytearray(off)
    def dirhdr(at, n_id): buf[at:at + 16] = u32(0) + u32(0) + u16(0) + u16(0) + u16(0) + u16(n_id)
    dirhdr(0, len(types))
    for k, (t, names) in enumerate(types.items()):
        buf[16 + 8 * k:24 + 8 * k] = u32(t) + u32(0x80000000 | layout[t])
        dirhdr(layout[t], len(names))
        for j, (i, d) in enumerate(names):
            at = layout[t] + 16 + 8 * j
            buf[at:at + 8] = u32(i) + u32(0x80000000 | lang_dirs[(t, i)])
            dirhdr(lang_dirs[(t, i)], 1)
            buf[lang_dirs[(t, i)] + 16:lang_dirs[(t, i)] + 24] = u32(0x409) + u32(data_entries[(t, i)])
            buf[data_entries[(t, i)]:data_entries[(t, i)] + 16] = u32(rva + blobs[(t, i)]) + u32(len(d)) + u32(1252) + u32(0)
            buf[blobs[(t, i)]:blobs[(t, i)] + len(d)] = d
    return bytes(buf)

def imports_section(rva, imports, is64):
    # imports: list of (dll, [names]); returns (bytes, {name: iat_rva}, import_dir (rva,size), iat (rva,size))
    n = len(imports)
    thunk = 8 if is64 else 4
    desc_size = 20 * (n + 1)
    pos = desc_size
    ilt_at, iat_at = [], []
    for dll, names in imports:
        ilt_at.append(pos); pos += thunk * (len(names) + 1)
    iat_start = pos
    for dll, names in imports:
        iat_at.append(pos); pos += thunk * (len(names) + 1)
    iat_size = pos - iat_start
    name_at = {}
    hint_at = {}
    for dll, names in imports:
        name_at[dll] = pos; pos += len(dll) + 1 + ((len(dll) + 1) & 1)
        for nm in names:
            hint_at[(dll, nm)] = pos; pos += 2 + len(nm) + 1; pos += pos & 1
    buf = bytearray(pos)
    slots = {}
    for k, (dll, names) in enumerate(imports):
        buf[20 * k:20 * k + 20] = u32(rva + ilt_at[k]) + u32(0) + u32(0) + u32(rva + name_at[dll]) + u32(rva + iat_at[k])
        buf[name_at[dll]:name_at[dll] + len(dll)] = dll.encode()
        for m, nm in enumerate(names):
            h = hint_at[(dll, nm)]
            buf[h:h + 2 + len(nm)] = u16(m) + nm.encode()
            ent = (u64 if is64 else u32)(rva + h)
            buf[ilt_at[k] + thunk * m:ilt_at[k] + thunk * (m + 1)] = ent
            buf[iat_at[k] + thunk * m:iat_at[k] + thunk * (m + 1)] = ent
            slots[nm] = rva + iat_at[k] + thunk * m
    return bytes(buf), slots, (rva, desc_size + 0), (rva + iat_start, iat_size)

def build_pe(is64=False, gui=True, imports=None, resources=None, extra=None, dll=False, text_message=(b'Seed', b'Hello from a seed program')):
    imports = imports or [('KERNEL32.dll', ['ExitProcess'])]
    base = 0x140000000 if is64 else 0x400000
    TEXT_RVA, IDATA_RVA, DATA_RVA, RSRC_RVA = 0x1000, 0x2000, 0x3000, 0x4000
    idata, slots, impdir, iat = imports_section(IDATA_RVA, imports, is64)
    title, text = text_message
    data = pad(title + b'\0' + text + b'\0' + b'seed data section\0', 16)
    title_rva, text_rva = DATA_RVA, DATA_RVA + len(title) + 1
    code = b''
    if 'MessageBoxA' in slots:
        if is64:
            code += bytes([0x48, 0x83, 0xec, 0x28, 0x31, 0xc9])
            at = TEXT_RVA + len(code) + 7; code += bytes([0x48, 0x8d, 0x15]) + struct.pack('<i', text_rva - at)
            at = TEXT_RVA + len(code) + 7; code += bytes([0x4c, 0x8d, 0x05]) + struct.pack('<i', title_rva - at)
            code += bytes([0x45, 0x31, 0xc9])
            at = TEXT_RVA + len(code) + 6; code += bytes([0xff, 0x15]) + struct.pack('<i', slots['MessageBoxA'] - at)
        else:
            code += bytes([0x6a, 0, 0x68]) + u32(base + title_rva) + bytes([0x68]) + u32(base + text_rva) + bytes([0x6a, 0, 0xff, 0x15]) + u32(base + slots['MessageBoxA'])
    if is64:
        if not code: code += bytes([0x48, 0x83, 0xec, 0x28])
        code += bytes([0x31, 0xc9])
        at = TEXT_RVA + len(code) + 6; code += bytes([0xff, 0x15]) + struct.pack('<i', slots['ExitProcess'] - at)
    else:
        code += bytes([0x6a, 0, 0xff, 0x15]) + u32(base + slots['ExitProcess'])
    code += bytes([0xcc])
    text_sec = pad(code, 0x200)
    sections = [('.text', TEXT_RVA, text_sec, 0x60000020), ('.idata', IDATA_RVA, idata, 0xc0000040), ('.data', DATA_RVA, data, 0xc0000040)]
    rva = RSRC_RVA
    rsrc = None
    if resources:
        rsrc = resource_tree(resources, rva)
        sections.append(('.rsrc', rva, rsrc, 0x40000040)); rva += align(len(rsrc), 0x1000)
    for nm, content, ch in (extra or []):
        sections.append((nm, rva, content, ch)); rva += align(len(content), 0x1000)
    image_size = rva if not rsrc or extra else RSRC_RVA + align(len(rsrc), 0x1000)
    image_size = max(s[1] + align(len(s[2]), 0x1000) for s in sections)
    opt_size = 0xf0 if is64 else 0xe0
    nsec = len(sections)
    hdr_size = 0x400
    raw = hdr_size
    sechdrs = b''; bodies = b''
    for nm, r, content, ch in sections:
        rs = align(len(content), 0x200)
        sechdrs += nm.encode().ljust(8, b'\0') + u32(len(content)) + u32(r) + u32(rs) + u32(raw) + u32(0) * 3 + u32(ch)
        bodies += pad(content, 0x200); raw += rs
    dirs = [(0, 0)] * 16
    dirs[1] = (impdir[0], impdir[1]); dirs[12] = iat
    if rsrc: dirs[2] = (RSRC_RVA, len(rsrc))
    dd = b''.join(u32(a) + u32(b) for a, b in dirs)
    chars = 0x0022 if is64 else 0x0102
    if dll: chars |= 0x2000
    fh = u16(0x8664 if is64 else 0x14c) + u16(nsec) + u32(1764583200) + u32(0) + u32(0) + u16(opt_size) + u16(chars)
    subsystem = 2 if gui else 3
    common = u32(0x200) + u32(len(text_sec)) + u32(0) + u32(0) + u32(TEXT_RVA) + u32(TEXT_RVA)
    if is64:
        opt = u16(0x20b) + bytes([14, 0]) + common[:12] + u32(TEXT_RVA) + u32(TEXT_RVA) + u64(base)
        opt = u16(0x20b) + bytes([14, 0]) + u32(len(text_sec)) + u32(len(bodies)) + u32(0) + u32(TEXT_RVA) + u32(TEXT_RVA) + u64(base)
        opt += u32(0x1000) + u32(0x200) + u16(6) + u16(0) + u16(0) + u16(0) + u16(6) + u16(0) + u32(0) + u32(image_size) + u32(hdr_size) + u32(0) + u16(subsystem) + u16(0x8160) + u64(0x100000) + u64(0x1000) + u64(0x100000) + u64(0x1000) + u32(0) + u32(16) + dd
    else:
        opt = u16(0x10b) + bytes([14, 0]) + u32(len(text_sec)) + u32(len(bodies)) + u32(0) + u32(TEXT_RVA) + u32(TEXT_RVA) + u32(DATA_RVA) + u32(base)
        opt += u32(0x1000) + u32(0x200) + u16(5) + u16(1) + u16(0) + u16(0) + u16(5) + u16(1) + u32(0) + u32(image_size) + u32(hdr_size) + u32(0) + u16(subsystem) + u16(0x8140) + u32(0x100000) + u32(0x1000) + u32(0x100000) + u32(0x1000) + u32(0) + u32(16) + dd
    assert len(opt) == opt_size, (len(opt), opt_size)
    dos = b'MZ' + b'\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0\xb8\0\0\0\0\0\0\0\x40\0' + b'\0' * 34 + u32(0x80)
    stub = bytes([0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21]) + b'This program cannot be run in DOS mode.\r\r\n$'
    dosblock = pad(dos + stub, 0x80)
    assert len(dosblock) == 0x80, len(dosblock)
    headers = dosblock + b'PE\0\0' + fh + opt + sechdrs
    return pad(headers, hdr_size) + bodies

def executables():
    icon = icon_dib()
    version = version_info([('CompanyName', 'Example Software'), ('FileDescription', 'Seed demo program'), ('FileVersion', '1.2.3.4'), ('InternalName', 'seed'), ('LegalCopyright', 'Public domain'), ('OriginalFilename', 'seed.exe'), ('ProductName', 'Seed Demo'), ('ProductVersion', '1.2.3.4')])
    manifest = b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\r\n  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo>\r\n</assembly>\r\n'
    res = [(3, 1, icon), (14, 1, icon_group([(1, len(icon))])), (16, 1, version), (24, 1, manifest)]
    imp = [('KERNEL32.dll', ['ExitProcess', 'GetModuleHandleA']), ('USER32.dll', ['MessageBoxA'])]
    put('executable', 'pe32_gui_imports_resources.exe', build_pe(False, True, imp, res, extra=[('.reloc', pad(u32(0x1000) + u32(12) + u16(0x3000) + u16(0), 4), 0x42000040)]))
    put('executable', 'pe32plus_gui_imports_resources.exe', build_pe(True, True, imp, res))
    put('executable', 'pe32_console_kernel32_only.exe', build_pe(False, False))
    put('executable', 'pe32plus_console_version_only.exe', build_pe(True, False, resources=[(16, 1, version)]))
    put('executable', 'pe32_dll_like.dll', build_pe(False, True, dll=True, resources=[(16, 1, version)]))

def pictures():
    def chunk(k, d): return struct.pack('>I', len(d)) + k + d + struct.pack('>I', zlib.crc32(k + d) & 0xffffffff)
    w = h = 16
    raw = b''
    for y in range(h):
        raw += b'\0' + b''.join(bytes([x * 16, y * 16, (x + y) * 8 % 256]) for x in range(w))
    png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'tEXt', b'Comment\0seed picture') + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')
    p = WORK + '/seed.png'; open(p, 'wb').write(png)
    put('pictures', 'python_zlib_rgb16.png', png)
    for fmt, ext in [('gif', 'gif'), ('bmp', 'bmp'), ('jpeg', 'jpg'), ('tiff', 'tif'), ('png', 'png')]:
        q = WORK + f'/sips.{ext}'
        r = subprocess.run(['sips', '-s', 'format', fmt, p, '--out', q], env=ENV, capture_output=True)
        if r.returncode == 0 and os.path.exists(q): put('pictures', f'sips_16x16.{ext}', slurp(q))

def documents():
    t = os.path.join(WORK, 'doc.txt')
    open(t, 'w').write('Seed document\n\nThis paragraph has plain words, then bold text and a list.\n\n- first item\n- second item\n')
    for fmt, ext, fmtdir in [('rtf', 'rtf', 'rtf'), ('docx', 'docx', 'ooxml'), ('doc', 'doc', 'ole2'), ('html', 'html', 'html'), ('odt', 'odt', 'others'), ('webarchive', 'webarchive', 'others')]:
        q = os.path.join(WORK, 'textutil.' + ext)
        r = subprocess.run(['textutil', '-convert', fmt, t, '-output', q], env=ENV, capture_output=True)
        if r.returncode == 0 and os.path.exists(q): put(fmtdir, f'textutil.{ext}', slurp(q))
    # a minimal handwritten xlsx and docx with stored and deflated members
    ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>'
    rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
    wb = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    wbrels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>'
    sheet = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>42</v></c></row><row r="3"><c r="A3" t="s"><v>3</v></c><c r="B3"><f>B2*2</f><v>84</v></c></row></sheetData></worksheet>'
    sst = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="4" uniqueCount="4"><si><t>Item</t></si><si><t>Count</t></si><si><t>Apples</t></si><si><t>Double</t></si></sst>'
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for n, c, m in [('[Content_Types].xml', ct, zipfile.ZIP_DEFLATED), ('_rels/.rels', rels, zipfile.ZIP_STORED), ('xl/workbook.xml', wb, zipfile.ZIP_DEFLATED), ('xl/_rels/workbook.xml.rels', wbrels, zipfile.ZIP_STORED), ('xl/worksheets/sheet1.xml', sheet, zipfile.ZIP_DEFLATED), ('xl/sharedStrings.xml', sst, zipfile.ZIP_STORED)]:
            z.writestr(zipfile.ZipInfo(n, (2026, 12, 1, 10, 0, 0)), c, m)
    put('ooxml', 'handwritten_workbook.xlsx', b.getvalue())
    dct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
    drels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    doc = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello from a small docx.</w:t></w:r></w:p><w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Bold second paragraph.</w:t></w:r></w:p></w:body></w:document>'
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for n, c, m in [('[Content_Types].xml', dct, zipfile.ZIP_DEFLATED), ('_rels/.rels', drels, zipfile.ZIP_STORED), ('word/document.xml', doc, zipfile.ZIP_STORED)]:
            z.writestr(zipfile.ZipInfo(n, (2026, 12, 1, 10, 0, 0)), c, m)
    put('ooxml', 'handwritten_document.docx', b.getvalue())

def pdfs():
    def build(objs, trailer_extra=b'', version=b'1.4'):
        out = b'%PDF-' + version + b'\n%\xe2\xe3\xcf\xd3\n'
        offs = []
        for i, o in enumerate(objs, 1):
            offs.append(len(out)); out += b'%d 0 obj\n' % i + o + b'\nendobj\n'
        x = len(out)
        out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)
        for o in offs: out += b'%010d 00000 n \n' % o
        out += b'trailer\n<< /Size %d /Root 1 0 R %s>>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, trailer_extra, x)
        return out
    content = b'BT /F1 18 Tf 40 150 Td (Hello from a seed PDF) Tj ET'
    base = [b'<< /Type /Catalog /Pages 2 0 R >>', b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
            b'<< /Length %d >>\nstream\n' % len(content) + content + b'\nendstream', b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>']
    put('pdf', 'plain_with_xref.pdf', build(base))
    flate = zlib.compress(content)
    js = b"app.alert('Hello from a seed script');"
    objs = list(base)
    objs[0] = b'<< /Type /Catalog /Pages 2 0 R /OpenAction 6 0 R /Names << /JavaScript 7 0 R >> >>'
    objs[3] = b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(flate) + flate + b'\nendstream'
    objs += [b'<< /S /JavaScript /JS (' + js + b') >>', b'<< /Names [(Seed) 8 0 R] >>', b'<< /S /JavaScript /JS 9 0 R >>']
    fjs = zlib.compress(js)
    objs += [b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(fjs) + fjs + b'\nendstream']
    put('pdf', 'flate_stream_and_javascript_action.pdf', build(objs))
    put('pdf', 'info_dictionary_and_hex_name.pdf', build(base + [b'<< /Title (Seed document) /Author (Example) /Producer (hand) >>'], b'/Info 6 0 R '))
    p = WORK + '/plain.pdf'; open(p, 'wb').write(build(base))
    r = subprocess.run(['qpdf', '--object-streams=generate', '--stream-data=compress', p, WORK + '/objstm.pdf'], capture_output=True)
    if os.path.exists(WORK + '/objstm.pdf'): put('pdf', 'qpdf_object_streams_xref_stream.pdf', slurp(WORK + '/objstm.pdf'))
    r = subprocess.run(['qpdf', '--allow-weak-crypto', '--encrypt', '', 'owner', '128', '--', p, WORK + '/enc.pdf'], capture_output=True)
    if os.path.exists(WORK + '/enc.pdf'): put('pdf', 'qpdf_encrypted_rc4_128.pdf', slurp(WORK + '/enc.pdf'))
    r = subprocess.run(['qpdf', '--encrypt', '', 'owner', '256', '--', p, WORK + '/enc256.pdf'], capture_output=True)
    if os.path.exists(WORK + '/enc256.pdf'): put('pdf', 'qpdf_encrypted_aes_256.pdf', slurp(WORK + '/enc256.pdf'))

def flash():
    def rect(): return bytes([0x78, 0x00, 0x05, 0x5f, 0x00, 0x00, 0x0f, 0xa0, 0x00])  # 11000x8000 twips
    def tag(code, data):
        if len(data) < 63: return struct.pack('<H', code << 6 | len(data)) + data
        return struct.pack('<HI', code << 6 | 63, len(data)) + data
    body = rect() + struct.pack('<HH', 0x0c00, 1) + tag(9, bytes([0xff, 0xff, 0xff])) + tag(12, bytes([0x96, 0x08, 0x00, 0x00]) + b'Hello from a seed movie\0' + bytes([0x26, 0, ])) + tag(1, b'') + tag(0, b'')
    ver = 10
    total = 8 + len(body)
    put('flash', 'fws_uncompressed.swf', b'FWS' + bytes([ver]) + u32(total) + body)
    put('flash', 'cws_zlib.swf', b'CWS' + bytes([ver]) + u32(total) + zlib.compress(body))
    lz = lzma.compress(body, format=lzma.FORMAT_ALONE, filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 16}])
    props, rest = lz[:5], lz[13:]
    put('flash', 'zws_lzma.swf', b'ZWS' + bytes([13]) + u32(total) + u32(len(rest)) + props + rest)

def text_files():
    put('plain_text', 'utf8_notes.txt', 'Meeting notes\nCaf\u00e9 menu: cr\u00e8me br\u00fbl\u00e9e, na\u00efve salad, \u00fcber coffee.\nPrices: \u20ac4.50, \u00a33.20.\n'.encode('utf-8'))
    put('plain_text', 'utf8_with_bom.txt', b'\xef\xbb\xbf' + 'Plain ASCII line one\nSecond line with a tab\there\n'.encode())
    put('plain_text', 'utf16le_bom.txt', b'\xff\xfe' + 'Hello from a UTF-16 text file.\r\nSecond line, with accents: caf\u00e9.\r\n'.encode('utf-16-le'))
    put('plain_text', 'utf16be_bom.txt', b'\xfe\xff' + 'Hello from a big endian text file.\r\n'.encode('utf-16-be'))
    put('plain_text', 'ascii_crlf.txt', b'line one\r\nline two\r\nline three\r\n')
    put('script', 'sample.js', 'function greet(name) {\n  var message = "Hello, " + name;\n  console.log(message);\n  return message.length;\n}\n\nvar names = ["Ada", "Grace", "Linus"];\nfor (var i = 0; i < names.length; i++) {\n  greet(names[i]);\n}\n')
    put('script', 'sample.vbs', 'Option Explicit\r\nDim fso, name\r\nSet fso = CreateObject("Scripting.FileSystemObject")\r\nname = "seed.txt"\r\nIf fso.FileExists(name) Then\r\n  WScript.Echo "found " & name\r\nElse\r\n  WScript.Echo "missing " & name\r\nEnd If\r\n')
    put('script', 'sample.ps1', 'param([string]$Path = ".")\r\n$files = Get-ChildItem -Path $Path -File\r\nforeach ($f in $files) {\r\n    Write-Output ("{0} {1}" -f $f.Name, $f.Length)\r\n}\r\n')
    put('script', 'sample.sh', '#!/bin/sh\nset -e\nfor f in *.txt; do\n  echo "file: $f"\n  wc -l "$f"\ndone\nexit 0\n')
    put('script', 'sample.php', '<?php\n$items = array("apple", "pear", "plum");\nforeach ($items as $i => $item) {\n    echo $i . ": " . htmlspecialchars($item) . "\\n";\n}\n?>\n')
    put('script', 'sample.bat', '@echo off\r\nset NAME=seed\r\nif exist %NAME%.txt (\r\n  echo found %NAME%.txt\r\n) else (\r\n  echo missing %NAME%.txt\r\n)\r\npause\r\n')
    put('script', 'sample.py', 'import sys\n\ndef main(argv):\n    for n, a in enumerate(argv):\n        print(n, a)\n    return 0\n\nif __name__ == "__main__":\n    sys.exit(main(sys.argv))\n')

def html():
    page = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Seed &amp; sample page</title>
<link rel="stylesheet" href="style.css">
<style type="text/css">
body { font-family: sans-serif; margin: 1em; }
.note { color: #336699; }
</style>
<script src="https://example.com/lib/app.js"></script>
</head>
<body onload="init()">
<h1>Welcome &mdash; caf&eacute; &#169; 2026</h1>
<p class="note">See the <a href="https://example.com/docs">docs</a>, the <a href="/about.html">about page</a>
or <a href="mailto:info@example.com">write to us</a>. 5 &lt; 6 &amp;&amp; 7 &gt; 3.</p>
<img src="logo.png" alt="logo" width="32" height="32">
<img src="data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==" alt="dot">
<form action="/submit" method="post">
  <label>Name <input type="text" name="name" value="Ada"></label>
  <input type="password" name="pw">
  <select name="kind"><option>one</option><option selected>two</option></select>
  <textarea name="msg">Hello</textarea>
  <input type="submit" value="Send">
</form>
<iframe src="https://example.com/frame.html" width="100" height="50"></iframe>
<script type="text/javascript">
  function init() {
    var el = document.getElementById("out");
    el.innerHTML = "loaded " + new Date().getFullYear();
  }
</script>
<div id="out"></div>
</body>
</html>
'''
    put('html', 'page_links_forms_scripts.html', page)
    put('html', 'minimal_old_style.htm', '<HTML><HEAD><TITLE>Old page</TITLE></HEAD>\n<BODY BGCOLOR="#ffffff">\n<H2>Links</H2>\n<A HREF="page2.htm">next</A> <BR>\n<IMG SRC="a.gif">\n<SCRIPT LANGUAGE="JavaScript">\ndocument.write("<b>written</b>");\n</SCRIPT>\n</BODY></HTML>\n')
    put('html', 'utf16le_bom.html', b'\xff\xfe' + '<html><head><title>Wide</title></head><body><p>Hello wide page</p><a href="http://example.com/">link</a></body></html>\r\n'.encode('utf-16-le'))
    xml_word = '<?xml version="1.0"?>\n<?mso-application progid="Word.Document"?>\n<w:wordDocument xmlns:w="http://schemas.microsoft.com/office/word/2003/wordml"><w:body><w:p><w:r><w:t>Word 2003 XML</w:t></w:r></w:p></w:body></w:wordDocument>\n'
    put('others', 'word_2003_xml.xml', xml_word)

def mail():
    m = EmailMessage()
    m['From'] = 'Alice Example <alice@example.com>'; m['To'] = 'Bob <bob@example.org>'; m['Subject'] = 'Simple greeting'
    m['Date'] = DATE; m['Message-ID'] = '<seed-simple@example.com>'
    m.set_content('Hello Bob,\n\nThis is a simple plain text message.\n\nRegards,\nAlice\n')
    put('mail', 'simple.eml', m.as_bytes())
    mp = MIMEMultipart('mixed', boundary='==seedboundary==')
    mp['From'] = 'alice@example.com'; mp['To'] = 'bob@example.org'; mp['Subject'] = 'Report attached'; mp['Date'] = DATE; mp['Message-ID'] = '<seed-multi@example.com>'
    qp = MIMEText('Caf\u00e9 notes: the total is \u20ac 12,50 and the line is long enough to need soft wrapping in quoted printable encoding, see above.\n', 'plain', 'utf-8')
    encoders.encode_quopri(qp) if False else None
    mp.attach(qp)
    part = MIMEBase('application', 'octet-stream'); part.set_payload(lcg(200)); encoders.encode_base64(part)
    part.add_header('Content-Disposition', 'attachment', filename='data.bin'); mp.attach(part)
    txt = MIMEText(TEXT.decode(), 'plain'); txt.add_header('Content-Disposition', 'attachment', filename='notes.txt'); mp.attach(txt)
    put('mail', 'multipart_base64_and_quoted_printable.eml', mp.as_bytes())
    inner = EmailMessage(); inner['From'] = 'carol@example.net'; inner['To'] = 'alice@example.com'; inner['Subject'] = 'Original message'; inner['Date'] = DATE
    inner.set_content('This is the forwarded original.\n')
    outer = EmailMessage(); outer['From'] = 'alice@example.com'; outer['To'] = 'bob@example.org'; outer['Subject'] = 'Fwd: Original message'; outer['Date'] = DATE
    outer.set_content('See the message below.\n')
    outer.add_attachment(inner)
    put('mail', 'nested_message_rfc822.eml', outer.as_bytes())
    box = b''
    for n in range(3):
        mm = EmailMessage(); mm['From'] = f'user{n}@example.com'; mm['To'] = 'list@example.org'; mm['Subject'] = f'Message number {n}'; mm['Date'] = DATE
        mm.set_content(f'Body of message {n}.\nFrom the second line on.\n')
        box += b'From user%d@example.com Tue Dec  1 10:00:00 2026\n' % n + mm.as_bytes().replace(b'\nFrom ', b'\n>From ') + b'\n'
    put('mail', 'three_messages.mbox', box)
    data = lcg(90)
    lines = [binascii.b2a_uu(data[at:at + 45]) for at in range(0, len(data), 45)]
    u = b'begin 644 data.bin\n' + b''.join(lines) + b'`\nend\n'
    put('mail', 'uuencoded_body.eml', b'From: a@example.com\nTo: b@example.org\nSubject: uuencoded file\nDate: ' + DATE.encode() + b'\nContent-Type: text/plain\n\nThe file follows.\n\n' + u + b'\nThanks.\n')
    bounce = ("From: MAILER-DAEMON@example.org\nTo: alice@example.com\nSubject: Undelivered Mail Returned to Sender\nDate: " + DATE + "\nMIME-Version: 1.0\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"==bounce==\"\n\n--==bounce==\nContent-Type: text/plain; charset=us-ascii\n\nThis is the mail system. Your message could not be delivered to <nobody@example.net>: user unknown.\n\n--==bounce==\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; mail.example.org\n\nFinal-Recipient: rfc822; nobody@example.net\nAction: failed\nStatus: 5.1.1\nDiagnostic-Code: smtp; 550 5.1.1 user unknown\n\n--==bounce==\nContent-Type: text/rfc822-headers\n\nFrom: alice@example.com\nTo: nobody@example.net\nSubject: hello\n\n--==bounce==--\n")
    put('mail', 'bounce_delivery_status_report.eml', bounce)
    mh = MIMEMultipart('related', boundary='==mht==')
    mh['From'] = '<Saved by seed>'; mh['Subject'] = 'Saved page'; mh['Date'] = DATE; mh['MIME-Version'] = '1.0'
    hp = MIMEText('<html><body><h1>Saved</h1><img src="cid:logo"></body></html>', 'html', 'utf-8'); mh.attach(hp)
    ip = MIMEBase('image', 'gif'); ip.set_payload(base64.b64decode('R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==')); encoders.encode_base64(ip); ip.add_header('Content-ID', '<logo>'); mh.attach(ip)
    put('mail', 'mhtml_page.mht', mh.as_bytes())
    # TNEF
    def attr(level, ident, data):
        return bytes([level]) + u32(ident) + u32(len(data)) + data + u16(sum(data) & 0xffff)
    tn = u32(0x223e9f78) + u16(0x0001)
    tn += attr(1, 0x00089006, u32(0x00010000))
    tn += attr(2, 0x00069002, u16(1) + u32(0) + u16(0) + u16(0) + u32(0) if False else struct.pack('<HIHHI', 1, 0, 0, 0, 0))
    tn += attr(2, 0x00018010, b'hello.txt\0')
    tn += attr(2, 0x0006800f, b'hello from a TNEF attachment\n')
    put('mail', 'winmail.dat', tn)

def misc():
    wav = io.BytesIO()
    with wave.open(wav, 'wb') as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000); w.writeframes(b''.join(struct.pack('<h', int(8000 * ((i % 40) - 20) / 20)) for i in range(400)))
    put('others', 'tone.wav', wav.getvalue())
    src = WORK + '/mod.py'; open(src, 'w').write('def add(a, b):\n    return a + b\n\nprint(add(2, 3))\n')
    # Java class with a tiny Hello method written by hand
    def cp_utf8(s): return b'\x01' + struct.pack('>H', len(s)) + s.encode()
    cpool = [cp_utf8('Hello'), b'\x07\x00\x01', cp_utf8('java/lang/Object'), b'\x07\x00\x03', cp_utf8('<init>'), cp_utf8('()V'), cp_utf8('Code')]
    cls = b'\xca\xfe\xba\xbe' + struct.pack('>HHH', 0, 52, len(cpool) + 1) + b''.join(cpool)
    cls += struct.pack('>HHHH', 0x21, 2, 4, 0) + struct.pack('>HH', 0, 1)
    code = bytes([0x2a, 0xb7, 0, 0, 0xb1])
    cls += struct.pack('>HHHH', 1, 5, 6, 1) + struct.pack('>HIHH', 7, 12 + len(code), 1, 1) + struct.pack('>I', len(code)) + code + struct.pack('>HH', 0, 0) + struct.pack('>H', 0)
    put('others', 'hello_class_header.class', cls)
    put('others', 'sample.ps', '%!PS-Adobe-3.0\n%%Title: seed\n%%Pages: 1\n%%EndComments\n/Helvetica findfont 18 scalefont setfont\n72 700 moveto\n(Hello from PostScript) show\nshowpage\n%%EOF\n')
    put('others', 'sample.hqx', '(This file must be converted with BinHex 4.0)\n:#h4[FbjKE\'9dFQPd!&0*8e3!!!!!!!!!!!!!!!!!!!!3!"&!!!!!!!3!!!!!-!!!:\n')
    # SZDD (MS compress) with literal-only flags
    data = TEXT
    body = b''
    for i in range(0, len(data), 8):
        chunk = data[i:i + 8]; body += bytes([(1 << len(chunk)) - 1]) + chunk
    put('others', 'ms_compress_literals.tx_', b'SZDD\x88\xf0\x27\x33\x41\x00' + u32(len(data)) + body)
    # Windows shortcut (LNK)
    rel = '..\\docs\\notes.txt'
    lnk = u32(0x4c) + bytes([0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]) + u32(0x00000008 | 0x00000080 | 0x00000020) + u32(0x20) + u64(0) * 3 + u32(len(TEXT)) + u32(0) + u32(1) + u16(0) * 2 + u32(0) * 2
    lnk += u16(0) if False else b''
    lnk += u16(len('Seed notes')) + utf16('Seed notes') + u16(len(rel)) + utf16(rel) + u32(0)
    put('others', 'shortcut_relative_path.lnk', lnk)
    # CHM: header only
    itsf = b'ITSF' + u32(3) + u32(0x60) + u32(1) + u32(0x5d4fc0a0) + u32(0x409) + bytes.fromhex('107d0cc0 4213d111 9fb600a0 c9cd2ee9'.replace(' ', '')) + bytes.fromhex('117d0cc0 4213d111 9fb600a0 c9cd2ee9'.replace(' ', ''))
    itsf += u64(0x60) + u64(0x54 + 0x1000) + u64(0x60 + 0x54 + 0x1000) + u64(0) + u64(0x60 + 0x54 + 0x1000)
    itsp = b'ITSP' + u32(1) + u32(0x54) + u32(0x0a) + u32(0x1000) + u32(2) + u32(0xffffffff) + u32(1) + u32(1) + u32(0xffffffff) + u32(1) + u32(0x409) + bytes(16) + bytes(16)
    put('others', 'help_header_only.chm', pad(itsf, 0x60) + itsp[:0x54])
    # Symbian SIS header
    put('others', 'symbian_header_only.sis', u32(0x10003a12) + u32(0x1000006d) + u32(0x10000419)[:0] + u32(0x10000419) + u32(0x0a0b0c0d) + u16(0x1234) + u16(1) + u16(1) + u16(0) * 4 + bytes(32))
    # NSIS installer header after a small PE stub
    stub = build_pe(False, True)
    nsis = u32(0) + bytes.fromhex('efbeadde') + b'NullsoftInst' + u32(0x400) + u32(0x1000) + u32(0x300) + b'\0' * 0x300
    put('others', 'nsis_installer_header.exe', pad(stub, 0x200) + nsis)
    # InstallShield-style MSI container: an OLE2 file named by the builder? placeholder omitted
    def lha(name, data, method=b'-lh0-'):
        hdr = bytes([0, 0]) + method + u32(len(data)) + u32(len(data)) + u32(0x5a8a6c20) + bytes([0x20, 0]) + bytes([len(name)]) + name + u16(zlib.crc32(data) & 0xffff)
        hdr = bytes([len(hdr) - 2, sum(hdr[2:]) & 0xff]) + hdr[2:]
        return hdr + data
    put('others', 'lha_stored_two_files.lzh', lha(b'notes.txt', TEXT) + lha(b'data.csv', CSV) + b'\0')
    # ARJ main header (compress=0 stored), enough for typing
    def arj_hdr(basic):
        return b'\x60\xea' + u16(len(basic)) + basic + u32(zlib.crc32(basic) & 0xffffffff) + u16(0)
    basic = bytes([30, 11, 1, 0, 0, 2, 0, 0]) + u32(0x5a8a6c20) + u32(0) + u32(0) + u32(0) + u16(0) + u16(0) + u16(0) + b'seed.arj\0' + b'\0'
    basic = bytes([34 if False else 30, 6, 1, 0, 0, 2, 0, 0]) + u32(0x5a8a6c20) + u32(0) + u32(0) + u32(0) + u16(0) + u16(0) + bytes(2) + b'seed.arj\0\0'
    put('others', 'arj_main_header_only.arj', b'\x60\xea' + u16(len(basic)) + basic + u32(zlib.crc32(basic) & 0xffffffff) + u16(0) + b'\x60\xea\x00\x00')

def disks():
    # MBR with two partitions
    mbr = bytearray(512)
    mbr[0:3] = bytes([0xeb, 0x3c, 0x90])
    mbr[446:462] = bytes([0x80, 0x01, 0x01, 0x00, 0x0b, 0xfe, 0xff, 0xff]) + u32(2048) + u32(20480)
    mbr[462:478] = bytes([0x00, 0xfe, 0xff, 0xff, 0x83, 0xfe, 0xff, 0xff]) + u32(22528) + u32(8192)
    mbr[510:512] = b'\x55\xaa'
    put('disk_image', 'mbr_two_partitions.img', bytes(mbr) + bytes(512))
    # GPT: protective MBR, header, 4 entries
    pm = bytearray(512); pm[446:462] = bytes([0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff]) + u32(1) + u32(0xffffffff); pm[510:512] = b'\x55\xaa'
    entries = bytearray(128 * 4)
    for k, (t, first, last, name) in enumerate([(bytes.fromhex('28732ac11ff8d211ba4b00a0c93ec93b'), 2048, 4095, 'EFI System'), (bytes.fromhex('af3dc60f8384724771792 8f1 f7 '.replace(' ', '')[:0] or 'af3dc60f838472477979 8f1b'.replace(' ', '')) if False else bytes.fromhex('a2a0d0ebe5b9334487c068b6b72699c7'), 4096, 8191, 'Data')]):
        entries[128 * k:128 * k + 128] = t + bytes([k + 1] * 16) + u64(first) + u64(last) + u64(0) + utf16(name).ljust(72, b'\0')
    ecrc = zlib.crc32(bytes(entries)) & 0xffffffff
    hdr = bytearray(b'EFI PART' + u32(0x10000) + u32(92) + u32(0) + u32(0) + u64(1) + u64(16383) + u64(34) + u64(16350) + bytes.fromhex('00112233445566778899aabbccddeeff') + u64(2) + u32(128) + u32(128) + u32(ecrc))
    hdr[16:20] = u32(zlib.crc32(bytes(hdr)) & 0xffffffff)
    put('disk_image', 'gpt_two_partitions_header_and_entries.img', bytes(pm) + pad(bytes(hdr), 512) + bytes(entries))
    # ISO 9660 header: system area + primary volume descriptor + terminator
    def both(n, size=4): return struct.pack('<I', n) + struct.pack('>I', n)
    pvd = bytearray(2048)
    pvd[0:7] = b'\x01CD001\x01'
    pvd[8:40] = b'SEED'.ljust(32); pvd[40:72] = b'SEED_DISC'.ljust(32)
    pvd[80:88] = both(24); pvd[120:124] = struct.pack('<H', 1) + struct.pack('>H', 1)
    pvd[124:128] = struct.pack('<H', 1) + struct.pack('>H', 1); pvd[128:132] = struct.pack('<H', 2048) + struct.pack('>H', 2048)
    pvd[132:140] = both(10); pvd[140:144] = u32(19); pvd[148:152] = struct.pack('>I', 20)
    root = bytes([34, 0]) + both(21) + both(2048) + bytes([126, 12, 1, 10, 0, 0, 0]) + bytes([2, 0, 0]) + struct.pack('<H', 1) + struct.pack('>H', 1) + bytes([1, 0])
    pvd[156:190] = root
    pvd[190:318] = b' ' * 128
    pvd[813:830] = b'20261201100000000'.ljust(17, b'0')
    pvd[881] = 1
    term = b'\xffCD001\x01' + bytes(2041)
    put('disk_image', 'iso9660_volume_descriptors.iso', bytes(16 * 2048) + bytes(pvd) + term)
    be32 = lambda x: struct.pack('>I', x)
    koly = b'koly' + u32(4)[::-1] + be32(512) + bytes(500)
    put('disk_image', 'udif_trailer_only.dmg', bytes(1024) + koly)

def embedded():
    pe = build_pe(False, False)
    jpg = slurp(OUT + '/pictures/sips_16x16.jpg') if os.path.exists(OUT + '/pictures/sips_16x16.jpg') else b''
    put('embedded', 'text_then_pe.bin', TEXT + b'\n' + pe)
    put('embedded', 'jpeg_then_pe.jpg', jpg + pe)
    zipb = slurp(OUT + '/zip/info_zip_deflated.zip')
    put('embedded', 'png_then_zip.png', slurp(OUT + '/pictures/python_zlib_rgb16.png') + zipb)
    put('embedded', 'pe_then_zip_overlay.exe', pe + zipb)

if __name__ == '__main__':
    for f in [archivers, macho, elf, executables, pictures, documents, pdfs, flash, text_files, html, mail, misc, disks, embedded]:
        try: f()
        except Exception as e: print('FAILED', f.__name__, repr(e))
