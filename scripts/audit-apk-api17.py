#!/usr/bin/env python3
# Java, file: scripts/audit-apk-api17.py, target: Android 4.2.2 (API 17) / Dalvik
#
# Reproducible static audit of a built termux-app-android4 APK against API 17:
#   1. APK/manifest checks (minSdk 17, largeHeap, application class, v1 signature, armeabi-v7a only)
#   2. DEX checks for Dalvik (dex 035, no invoke-custom/polymorphic/method-handle, no default interface
#      methods, main dex contains TermuxApplication + MultiDex.install in attachBaseContext)
#   3. Java library API > 17 reference scan (java.util.function/stream/time/Optional/nio.file/Objects/
#      Base64/StandardCharsets/String.join/... via an API 17 android.jar symbol index). Desugar j$
#      runtime bridges and platform-API override bridges in AndroidX are categorized and allowlisted;
#      anything else fails.
#   4. Framework (android.* / dalvik.*) API > 17 reference scan, including inherited members called
#      through classes defined in the dex (e.g. `this.startForegroundService()` compiled with owner
#      RunCommandService). All references from Termux code must match an explicit allowlist entry with
#      a reason; `sdk_guard` entries are verified to contain an SDK_INT check + branch in bytecode.
#      Third-party references are reported by package; references from main dex (classes.dex) must be
#      allowlisted.
#   5. Native ELF check: libtermux.so is ELF32 ARM with .note.android.ident API level 17.
#
# Usage:
#   python3 scripts/audit-apk-api17.py --apk app.apk --api17-jar android-17/android.jar \
#       [--report dist/API17-AUDIT.txt]
# Exit code 0 iff all blocking checks pass.

import argparse
import hashlib
import os
import re
import struct
import sys
import zipfile
import zlib

# ---------------------------------------------------------------------------------------------
# DEX parser
# ---------------------------------------------------------------------------------------------

ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400
ACC_STATIC = 0x0008

OP_SIZE = [1] * 256
def _set(lo, hi, sz):
    for i in range(lo, hi + 1):
        OP_SIZE[i] = sz
_set(0x02, 0x02, 2); _set(0x03, 0x03, 3)
_set(0x05, 0x05, 2); _set(0x06, 0x06, 3)
_set(0x08, 0x08, 2); _set(0x09, 0x09, 3)
_set(0x13, 0x13, 2); _set(0x14, 0x14, 3); _set(0x15, 0x15, 2); _set(0x16, 0x16, 2)
_set(0x17, 0x17, 3); _set(0x18, 0x18, 5); _set(0x19, 0x19, 2)
_set(0x1a, 0x1a, 2); _set(0x1b, 0x1b, 3); _set(0x1c, 0x1c, 2)
_set(0x1e, 0x1e, 2); _set(0x1f, 0x1f, 2); _set(0x20, 0x20, 2); _set(0x22, 0x22, 2)
_set(0x23, 0x23, 2); _set(0x24, 0x24, 3); _set(0x25, 0x25, 3)
_set(0x26, 0x26, 3); _set(0x27, 0x27, 1); _set(0x28, 0x28, 1); _set(0x29, 0x29, 2)
_set(0x2a, 0x2a, 3); _set(0x2b, 0x2b, 3); _set(0x2c, 0x2c, 3)
_set(0x2d, 0x2d, 2); _set(0x2e, 0x2e, 2); _set(0x2f, 0x2f, 2); _set(0x30, 0x30, 2)
_set(0x31, 0x31, 2)
_set(0x32, 0x32, 2); _set(0x33, 0x33, 2); _set(0x34, 0x34, 2); _set(0x35, 0x35, 2)
_set(0x36, 0x36, 2); _set(0x37, 0x37, 2)
_set(0x38, 0x38, 2); _set(0x39, 0x39, 2); _set(0x3a, 0x3a, 2); _set(0x3b, 0x3b, 2)
_set(0x3c, 0x3c, 2); _set(0x3d, 0x3d, 2)
_set(0x44, 0x51, 2)
_set(0x52, 0x5f, 2)
_set(0x60, 0x6d, 2)
_set(0x6e, 0x72, 3)
_set(0x74, 0x78, 3)
_set(0x7b, 0x8f, 1)
_set(0x90, 0xaf, 2)
_set(0xb0, 0xcf, 1)
_set(0xd0, 0xd7, 2)
_set(0xd8, 0xe2, 2)
_set(0xfa, 0xfa, 4); _set(0xfb, 0xfb, 4)
_set(0xfc, 0xfc, 3); _set(0xfd, 0xfd, 3)
_set(0xfe, 0xfe, 2); _set(0xff, 0xff, 2)

INVOKE_OPS = set(range(0x6e, 0x73)) | set(range(0x74, 0x79)) | {0xfa, 0xfb, 0xfc, 0xfd}
FIELD_OPS = set(range(0x52, 0x6e))
TYPE_OPS = {0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25, 0xfe, 0xff}
SGET_OPS = set(range(0x60, 0x67))
IF_OPS = set(range(0x32, 0x3e))


def uleb128(d, p):
    r = 0
    s = 0
    while True:
        b = d[p]
        p += 1
        r |= (b & 0x7f) << s
        if b < 0x80:
            break
        s += 7
    return r, p


class Dex:
    def __init__(self, name, data):
        self.name = name
        self.d = d = data
        self.version = d[4:7].decode('ascii', 'replace')
        self.magic_ok = d[:4] == b'dex\n' and d[7:8] == b'\x00'
        self.adler_ok = (zlib.adler32(d[12:]) & 0xffffffff) == struct.unpack('<I', d[8:12])[0]
        self.sha1_ok = hashlib.sha1(d[32:]).digest() == d[12:32]
        self.size = len(d)
        map_off = struct.unpack('<I', d[52:56])[0]
        self.map_types = {}
        if map_off and map_off + 4 <= len(d):
            n = struct.unpack('<I', d[map_off:map_off + 4])[0]
            for i in range(n):
                off = map_off + 4 + 12 * i
                t, _u, sz, _o = struct.unpack('<HHII', d[off:off + 12])
                self.map_types[t] = sz
        self.call_site_ids = self.map_types.get(0x0007, 0)
        self.method_handles = self.map_types.get(0x0008, 0)

        n_s, off_s = struct.unpack('<II', d[56:64])
        self.strings = []
        for i in range(n_s):
            so = struct.unpack('<I', d[off_s + 4 * i:off_s + 4 * i + 4])[0]
            _ln, p = uleb128(d, so)
            e = d.index(b'\x00', p)
            self.strings.append(d[p:e].decode('utf-8', 'replace'))
        n_t, off_t = struct.unpack('<II', d[64:72])
        self.types = [self.strings[struct.unpack('<I', d[off_t + 4 * i:off_t + 4 * i + 4])[0]] for i in range(n_t)]
        n_p, off_p = struct.unpack('<II', d[72:80])
        self.protos = []
        for i in range(n_p):
            _sh, ret, params_off = struct.unpack('<III', d[off_p + 12 * i:off_p + 12 * i + 12])
            params = []
            if params_off:
                cnt = struct.unpack('<I', d[params_off:params_off + 4])[0]
                for j in range(cnt):
                    params.append(self.types[struct.unpack('<H', d[params_off + 4 + 2 * j:params_off + 4 + 2 * j + 2])[0]])
            self.protos.append((self.types[ret], params))
        n_f, off_f = struct.unpack('<II', d[80:88])
        self.fields = []
        for i in range(n_f):
            ci, ti = struct.unpack('<HH', d[off_f + 8 * i:off_f + 8 * i + 4])
            ni = struct.unpack('<I', d[off_f + 8 * i + 4:off_f + 8 * i + 8])[0]
            self.fields.append((self.types[ci], self.types[ti], self.strings[ni]))
        n_m, off_m = struct.unpack('<II', d[88:96])
        self.methods = []
        for i in range(n_m):
            ci, pi, ni = struct.unpack('<HHI', d[off_m + 8 * i:off_m + 8 * i + 8])
            self.methods.append((self.types[ci], self.strings[ni], self.protos[pi]))
        n_c, off_c = struct.unpack('<II', d[96:104])
        self.classes = []
        for i in range(n_c):
            ci, acc, superci, ifoff, _src, _ann, cdata, _sv = struct.unpack('<IIIIIIII', d[off_c + 32 * i:off_c + 32 * i + 32])
            ifaces = []
            if ifoff:
                cnt = struct.unpack('<I', d[ifoff:ifoff + 4])[0]
                for j in range(cnt):
                    ifaces.append(self.types[struct.unpack('<H', d[ifoff + 4 + 2 * j:ifoff + 4 + 2 * j + 2])[0]])
            self.classes.append({
                'name': self.types[ci], 'access': acc,
                'super': self.types[superci] if superci != 0xffffffff else None,
                'interfaces': ifaces, 'cdata': cdata, 'methods': [], 'fields': set(),
            })
        self.bad_opcodes = {}
        self.iface_code_methods = []
        for c in self.classes:
            self._parse_class_data(c)

    def method_sig(self, mi):
        o, n, (r, ps) = self.methods[mi]
        return n + '(' + ''.join(ps) + ')' + r

    def field_sig(self, fi):
        o, t, n = self.fields[fi]
        return n + ':' + t

    def sym(self, kind, idx):
        if kind == 'call':
            if idx < len(self.methods):
                o, n, (r, ps) = self.methods[idx]
                return o + '->' + n + '(' + ''.join(ps) + ')' + r
            return '<bad-method-%d>' % idx
        if kind == 'field':
            if idx < len(self.fields):
                o, t, n = self.fields[idx]
                return o + '->' + n + ':' + t
            return '<bad-field-%d>' % idx
        if kind == 'type':
            if idx < len(self.types):
                return self.types[idx]
            return '<bad-type-%d>' % idx
        return str(idx)

    def _parse_class_data(self, c):
        d = self.d
        p = c['cdata']
        if p == 0:
            return
        sf, p = uleb128(d, p)
        inf, p = uleb128(d, p)
        dm, p = uleb128(d, p)
        vm, p = uleb128(d, p)
        for cnt in (sf, inf):
            idx = 0
            for _ in range(cnt):
                diff, p = uleb128(d, p)
                _acc, p = uleb128(d, p)
                idx += diff
                c['fields'].add(idx)
        is_iface = bool(c['access'] & ACC_INTERFACE)
        for kind, cnt in (('direct', dm), ('virtual', vm)):
            idx = 0
            for _ in range(cnt):
                diff, p = uleb128(d, p)
                acc, p = uleb128(d, p)
                code, p = uleb128(d, p)
                idx += diff
                mi = idx
                if mi >= len(self.methods):
                    continue
                o, n, (r, ps) = self.methods[mi]
                rec = {'idx': mi, 'access': acc, 'code_off': code, 'kind': kind,
                       'owner': o, 'name': n, 'proto': (r, ps), 'refs': [], 'has_if': False,
                       'has_sdk_int': False}
                if code:
                    if is_iface and n != '<clinit>':
                        self.iface_code_methods.append((c['name'], n, hex(acc)))
                    self._decode(rec)
                c['methods'].append(rec)

    def _decode(self, rec):
        d = self.d
        code_off = rec['code_off']
        insns_size = struct.unpack('<I', d[code_off + 12:code_off + 16])[0]
        if insns_size == 0:
            return
        ins = struct.unpack('<%dH' % insns_size, d[code_off + 16:code_off + 16 + 2 * insns_size])
        out = []
        i = 0
        n = insns_size
        while i < n:
            w = ins[i]
            op = w & 0xff
            if op == 0x00 and (w >> 8) in (1, 2, 3):
                ident = w >> 8
                if ident == 1:
                    size = ins[i + 1] if i + 1 < n else 0
                    i += 4 + 2 * size
                elif ident == 2:
                    size = ins[i + 1] if i + 1 < n else 0
                    i += 2 + 4 * size
                else:
                    width = ins[i + 1] if i + 1 < n else 1
                    size = ins[i + 2] if i + 2 < n else 0
                    i += 4 + (size * width + 1) // 2
                continue
            sz = OP_SIZE[op]
            if op >= 0xfa:
                self.bad_opcodes[op] = self.bad_opcodes.get(op, 0) + 1
            if op in IF_OPS:
                rec['has_if'] = True
            if i + 1 < n:
                if op in INVOKE_OPS:
                    out.append(('call', ins[i + 1], op))
                elif op in FIELD_OPS:
                    fi = ins[i + 1]
                    out.append(('field', fi, op))
                    if op in SGET_OPS and fi < len(self.fields):
                        o, _t, fn = self.fields[fi]
                        if o == 'Landroid/os/Build$VERSION;' and fn == 'SDK_INT':
                            rec['has_sdk_int'] = True
                elif op in TYPE_OPS:
                    out.append(('type', ins[i + 1], op))
            i += sz
        rec['refs'] = out
        rec['has_guard'] = bool(rec['has_sdk_int'] and rec['has_if'])


# ---------------------------------------------------------------------------------------------
# API 17 android.jar symbol index (class file parser)
# ---------------------------------------------------------------------------------------------

def parse_classfile(data):
    if data[:4] != b'\xca\xfe\xba\xbe':
        return None
    p = 8
    cp_count = struct.unpack('>H', data[p:p + 2])[0]
    p += 2
    cp = [None] * cp_count
    i = 1
    while i < cp_count:
        tag = data[p]
        p += 1
        if tag == 1:
            ln = struct.unpack('>H', data[p:p + 2])[0]
            p += 2
            cp[i] = ('Utf8', data[p:p + ln].decode('utf-8', 'replace'))
            p += ln
        elif tag in (3, 4):
            cp[i] = (tag, data[p:p + 4])
            p += 4
        elif tag in (5, 6):
            cp[i] = (tag, data[p:p + 8])
            p += 8
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = (tag, struct.unpack('>H', data[p:p + 2])[0])
            p += 2
        elif tag in (9, 10, 11, 12, 17, 18):
            cp[i] = (tag, struct.unpack('>HH', data[p:p + 4]))
            p += 4
        elif tag == 15:
            cp[i] = (tag, data[p:p + 3])
            p += 3
        else:
            raise ValueError('bad constant pool tag %d' % tag)
        i += 1

    def utf(idx):
        return cp[idx][1]

    def cls(idx):
        return None if idx == 0 else utf(cp[idx][1])

    _acc, this_c, super_c, ifc = struct.unpack('>HHHH', data[p:p + 8])
    p += 8
    name = cls(this_c)
    sup = cls(super_c) if super_c else None
    ifaces = []
    for _ in range(ifc):
        ifaces.append(cls(struct.unpack('>H', data[p:p + 2])[0]))
        p += 2
    methods = set()
    fields = set()
    for kind in ('f', 'm'):  # class file layout: fields first, then methods
        cnt = struct.unpack('>H', data[p:p + 2])[0]
        p += 2
        for _ in range(cnt):
            _macc, ni, di, ac = struct.unpack('>HHHH', data[p:p + 8])
            p += 8
            mn = utf(ni)
            md = utf(di)
            if kind == 'm':
                methods.add(mn + md)
            else:
                fields.add(mn + ':' + md)
            for _ in range(ac):
                _an, alen = struct.unpack('>HI', data[p:p + 6])
                p += 6 + alen
    return name, {'super': sup, 'interfaces': ifaces, 'methods': methods, 'fields': fields}


class ApiJar:
    def __init__(self, path):
        self.classes = {}
        z = zipfile.ZipFile(path)
        for n in z.namelist():
            if n.endswith('.class'):
                r = parse_classfile(z.read(n))
                if r:
                    self.classes[r[0]] = r[1]

    @staticmethod
    def norm(c):
        if c and c.startswith('L') and c.endswith(';'):
            return c[1:-1]
        return c

    def _chain(self, cname):
        seen = set()
        stack = [cname]
        while stack:
            c = stack.pop()
            if not c or c in seen or c not in self.classes:
                continue
            seen.add(c)
            info = self.classes[c]
            if info['super']:
                stack.append(info['super'])
            stack.extend(info['interfaces'])
        return seen

    def has_class(self, cname):
        return self.norm(cname) in self.classes

    def has_method(self, cname, sig):
        cname = self.norm(cname)
        for c in self._chain(cname):
            if sig in self.classes[c]['methods']:
                return True
        return False

    def has_field(self, cname, sig):
        cname = self.norm(cname)
        for c in self._chain(cname):
            if sig in self.classes[c]['fields']:
                return True
        return False


# ---------------------------------------------------------------------------------------------
# Binary AndroidManifest.xml parser (AXML)
# ---------------------------------------------------------------------------------------------

def _parse_string_pool(d, off):
    _t, hsz, _sz = struct.unpack('<HHI', d[off:off + 8])
    count, _style_count, flags, strings_start, _styles_start = struct.unpack('<IIIII', d[off + 8:off + 28])
    utf8 = bool(flags & 0x100)
    offs = struct.unpack('<%dI' % count, d[off + 28:off + 28 + 4 * count])
    base = off + strings_start
    out = []
    for o in offs:
        p = base + o
        if utf8:
            # u16 utf16_len (1 or 2 bytes), u8 utf8_len (1 or 2 bytes)
            l = d[p]
            p += 2 if l & 0x80 else 1
            l = d[p]
            p += 2 if l & 0x80 else 1
            out.append(d[p:p + l].decode('utf-8', 'replace'))
        else:
            l = struct.unpack('<H', d[p:p + 2])[0]
            p += 2
            if l & 0x8000:
                l2 = struct.unpack('<H', d[p:p + 2])[0]
                p += 2
                l = ((l & 0x7fff) << 16) | l2
            out.append(d[p:p + 2 * l].decode('utf-16le', 'replace'))
    return out


def parse_axml(d):
    t, hsz, total = struct.unpack('<HHI', d[:8])
    if t != 0x0003:
        raise ValueError('not binary XML')
    strings = []
    resmap = []
    pos = hsz
    while pos + 8 <= len(d):
        ct, chsz, csz = struct.unpack('<HHI', d[pos:pos + 8])
        if csz < 8:
            break
        if ct == 0x0001:
            strings = _parse_string_pool(d, pos)
        elif ct == 0x0180:
            n = (csz - chsz) // 4
            resmap = list(struct.unpack('<%dI' % n, d[pos + chsz:pos + chsz + 4 * n]))
        elif ct == 0x0102:  # START_ELEMENT
            ns_idx, name_idx = struct.unpack('<II', d[pos + 16:pos + 24])
            attr_start, attr_size, attr_count = struct.unpack('<HHH', d[pos + 24:pos + 30])
            tag = strings[name_idx] if name_idx < len(strings) else '?'
            attrs = {}
            for i in range(attr_count):
                ao = pos + chsz + attr_start + i * attr_size
                ans, aname, araw, vsize, _res0, dtype, data = struct.unpack('<IIIHBB I', d[ao:ao + 20])
                an = strings[aname] if aname < len(strings) else '?'
                if dtype == 0x03:  # string
                    si = araw if araw != 0xffffffff else data
                    val = strings[si] if si < len(strings) else '?'
                elif dtype == 0x12:  # boolean
                    val = data != 0
                elif dtype in (0x10, 0x11):  # int
                    val = data if data < 0x80000000 else data - 0x100000000
                elif dtype == 0x01:
                    val = '@0x%08x' % data
                elif dtype == 0x02:
                    val = '?0x%08x' % data
                else:
                    val = '0x%08x' % data
                attrs[an] = val
            yield ('start', tag, attrs, len(resmap) and ns_idx)
        elif ct == 0x0103:  # END_ELEMENT
            pass
        pos += csz
    return


# ---------------------------------------------------------------------------------------------
# ELF note check (.note.android.ident API level)
# ---------------------------------------------------------------------------------------------

def elf_android_api(blob):
    info = {'ok': False}
    if blob[:4] != b'\x7fELF':
        return info
    cls = blob[4]
    if cls != 1:  # ELF32
        return info
    (e_type, e_machine) = struct.unpack('<HH', blob[16:20])
    e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack('<IIHHHHHH', blob[32:52])
    info.update({'type': e_type, 'machine': e_machine, 'elf32': True})
    shstr_off = shstr_sz = 0
    if e_shoff and e_shnum and e_shstrndx < e_shnum:
        rec = blob[e_shoff + e_shstrndx * e_shentsize:e_shoff + e_shstrndx * e_shentsize + 40]
        _n, _t, _f, _a, shstr_off, shstr_sz = struct.unpack('<IIIIII', rec[:24])
    api = None
    for i in range(e_shnum):
        rec = blob[e_shoff + i * e_shentsize:e_shoff + i * e_shentsize + 40]
        if len(rec) < 40:
            break
        sh_name, sh_type, _flags, _addr, sh_off, sh_size = struct.unpack('<IIIIII', rec[:24])
        if shstr_sz and sh_name < shstr_sz:
            end = blob.index(b'\x00', shstr_off + sh_name)
            nm = blob[shstr_off + sh_name:end].decode('ascii', 'replace')
        else:
            nm = ''
        if nm == '.note.android.ident':
            p = sh_off
            end = sh_off + sh_size
            while p + 12 <= end:
                namesz, descsz, ntype = struct.unpack('<III', blob[p:p + 12])
                p += 12
                name = blob[p:p + namesz].rstrip(b'\x00')
                p += (namesz + 3) & ~3
                desc = blob[p:p + descsz]
                p += (descsz + 3) & ~3
                if name == b'Android' and ntype == 1 and len(desc) >= 4:
                    api = struct.unpack('<I', desc[:4])[0]
    info['api'] = api
    info['ok'] = api is not None
    return info


# ---------------------------------------------------------------------------------------------
# ARM/Thumb NEON (Advanced SIMD) audit of ELF .text (VFP scalar allowed)
# ---------------------------------------------------------------------------------------------

def _elf32_sections(blob):
    if len(blob) < 52 or blob[:4] != b'\x7fELF' or blob[4] != 1 or blob[5] != 1:
        return None
    e_shoff, = struct.unpack('<I', blob[32:36])
    e_shentsize, e_shnum, e_shstrndx = struct.unpack('<HHH', blob[46:52])
    if not e_shoff or not e_shnum:
        return None
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        rec = blob[off:off + 40]
        if len(rec) < 40:
            break
        name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack('<IIIIIIIIII', rec)
        secs.append({'name': name, 'typ': typ, 'flags': flags, 'addr': addr, 'off': offset,
                     'size': size, 'link': link, 'info': info, 'entsize': entsize, 'sname': ''})
    if e_shstrndx < len(secs):
        sh = secs[e_shstrndx]
        for s in secs:
            if s['name'] < sh['size']:
                end = blob.find(b'\x00', sh['off'] + s['name'], sh['off'] + sh['size'])
                if end == -1:
                    end = sh['off'] + sh['size']
                s['sname'] = blob[sh['off'] + s['name']:end].decode('ascii', 'replace')
    return secs


def _elf32_symbols(blob, secs):
    out = []
    for s in secs:
        if s['typ'] not in (2, 11):  # SYMTAB, DYNSYM
            continue
        if s['link'] >= len(secs):
            continue
        strtab = secs[s['link']]
        ent = s['entsize'] or 16
        if ent < 16:
            continue
        for i in range(s['size'] // ent):
            off = s['off'] + i * ent
            if off + 16 > len(blob):
                break
            name_idx, value, size, info, _other, shndx = struct.unpack('<IIIBBH', blob[off:off + 16])
            if name_idx >= strtab['size']:
                nm = ''
            else:
                e = blob.find(b'\x00', strtab['off'] + name_idx, strtab['off'] + strtab['size'])
                nm = blob[strtab['off'] + name_idx:e if e != -1 else strtab['off'] + strtab['size']].decode('ascii', 'replace')
            # ARM ELF mapping symbols: $a (ARM), $t (Thumb), $d (data)
            if nm.startswith('$') and len(nm) >= 2 and nm[1] in 'atd':
                out.append({'name': nm, 'value': value, 'size': size, 'kind': 'map',
                            'mode': {'a': 'arm', 't': 'thumb', 'd': 'data'}[nm[1]], 'shndx': shndx})
            elif (info & 0xf) == 2 and size:  # STT_FUNC
                out.append({'name': nm, 'value': value, 'size': size, 'kind': 'func',
                            'mode': 'thumb' if (value & 1) else 'arm', 'shndx': shndx})
    return out


def audit_elf_neon(blob, libname, rep):
    """Disassemble ELF32 ARM .text respecting ARM/Thumb mapping symbols (or function symbols +
    .ARM.exidx + per-region mode inference for stripped binaries) and fail on any NEON/Advanced
    SIMD instruction. VFP scalar instructions (vldr/vstr/vpush/vpop/vmov s/d, vadd.f32 sN,
    vadd.f64 dN, vmla.f32 sN, ...) are allowed."""
    try:
        import capstone
        import capstone.arm_const as arm_const
    except Exception as e:
        rep.fail('no-neon', '%s: python capstone is required for the NEON disassembly audit (pip install capstone): %s' % (libname, e))
        return
    secs = _elf32_sections(blob)
    if not secs:
        rep.fail('no-neon', '%s: cannot parse ELF32 sections' % libname)
        return
    text = next((s for s in secs if s['sname'] == '.text'), None)
    if not text:
        rep.fail('no-neon', '%s: no .text section' % libname)
        return
    t_addr, t_off, t_size = text['addr'], text['off'], text['size']
    t_end = t_addr + t_size
    if t_off + t_size > len(blob) or t_size == 0:
        rep.fail('no-neon', '%s: invalid .text section bounds' % libname)
        return
    syms = _elf32_symbols(blob, secs)
    maps = sorted([s for s in syms if s['kind'] == 'map' and t_addr <= (s['value'] & ~1) < t_end],
                  key=lambda s: s['value'] & ~1)
    funcs = {}
    for s in syms:
        if s['kind'] == 'func':
            a = s['value'] & ~1
            if t_addr <= a < t_end:
                funcs.setdefault(a, s)

    starts = set([t_addr]) | set(funcs.keys())
    for s in secs:
        if s['sname'] == '.ARM.exidx' or s['typ'] == 0x70000001:
            for i in range(0, s['size'] - 7, 8):
                w1, _w2 = struct.unpack('<II', blob[s['off'] + i:s['off'] + i + 8])
                off = w1 & 0x7fffffff
                if w1 & 0x80000000:
                    off -= 0x80000000
                tgt = (s['addr'] + i + off) & ~1
                if t_addr <= tgt < t_end:
                    starts.add(tgt)

    md_cache = {}
    def disasm_region(start, end, mode):
        md = md_cache.get(mode)
        if md is None:
            md = capstone.Cs(capstone.CS_ARCH_ARM,
                             capstone.CS_MODE_THUMB if mode == 'thumb' else capstone.CS_MODE_ARM)
            md.detail = True
            md_cache[mode] = md
        off = t_off + (start - t_addr)
        insns = list(md.disasm(blob[off:off + (end - start)], start))
        return insns, sum(i.size for i in insns)

    if maps:
        mb = sorted(set([t_addr, t_end] + [m['value'] & ~1 for m in maps if t_addr <= (m['value'] & ~1) < t_end]
                        + [f for f in funcs if t_addr <= f < t_end]))
        regions = []
        for i in range(len(mb) - 1):
            a, b = mb[i], mb[i + 1]
            if b <= a:
                continue
            mode = None
            for m in maps:
                if (m['value'] & ~1) <= a:
                    mode = m['mode']
                else:
                    break
            if mode is None:
                mode = 'thumb' if (a in funcs and funcs[a]['mode'] == 'thumb') else 'arm'
            regions.append([a, b, mode, 'mapping-symbol'])
    else:
        sb = sorted(starts) + [t_end]
        regions = []
        for i in range(len(sb) - 1):
            a, b = sb[i], sb[i + 1]
            if b <= a:
                continue
            if a in funcs:
                regions.append([a, b, funcs[a]['mode'], 'symbol'])
                continue
            ln = b - a
            _it, cov_t = disasm_region(a, b, 'thumb')
            _ia, cov_a = disasm_region(a, b, 'arm')
            mode = None
            if cov_t == ln and cov_a * 2 < ln:
                mode = 'thumb'
            elif cov_a == ln and cov_t * 2 < ln:
                mode = 'arm'
            elif cov_t >= 8 and cov_t >= 3 * max(cov_a, 1) and cov_t - cov_a >= 8:
                mode = 'thumb'
            elif cov_a >= 8 and cov_a >= 3 * max(cov_t, 1) and cov_a - cov_t >= 8:
                mode = 'arm'
            regions.append([a, b, mode, 'inferred' if mode else 'ambiguous'])
        # Resolve ambiguous regions by inheriting the mode of an adjacent resolved region.
        changed = True
        while changed:
            changed = False
            for i, r in enumerate(regions):
                if r[2] is not None:
                    continue
                if i > 0 and regions[i - 1][1] == r[0] and regions[i - 1][2]:
                    r[2] = regions[i - 1][2]
                    r[3] = 'neighbor'
                    changed = True
                elif i + 1 < len(regions) and regions[i + 1][0] == r[1] and regions[i + 1][2]:
                    r[2] = regions[i + 1][2]
                    r[3] = 'neighbor'
                    changed = True
        for r in regions:
            if r[2] is None:
                a, b = r[0], r[1]
                _it, cov_t = disasm_region(a, b, 'thumb')
                _ia, cov_a = disasm_region(a, b, 'arm')
                # Tie -> ARM: misdecoding ARM bx lr as Thumb yields a phantom vrhadd.u16.
                r[2] = 'thumb' if cov_t > cov_a else 'arm'
                r[3] = 'default'

    hits = []
    total_insns = 0
    n_thumb = n_arm = n_data = 0
    for (a, b, mode, how) in regions:
        if mode == 'data':
            n_data += 1
            continue
        if mode == 'arm':
            n_arm += 1
        else:
            n_thumb += 1
        insns, _cov = disasm_region(a, b, mode)
        total_insns += len(insns)
        for ins in insns:
            is_neon = False
            try:
                if arm_const.ARM_GRP_NEON in ins.groups:
                    is_neon = True
            except Exception:
                pass
            if not is_neon:
                # Fallback mnemonic classification (only used if capstone group info is absent).
                parts = ins.mnemonic.split('.')
                base = parts[0]
                dt = parts[1] if len(parts) > 1 else ''
                if base in ('vld1', 'vld2', 'vld3', 'vld4', 'vst1', 'vst2', 'vst3', 'vst4',
                            'vmovl', 'vmovn', 'vmull', 'vmlal', 'vmlsl', 'vpadd', 'vpmax', 'vpmin',
                            'vdup', 'vext', 'vrev16', 'vrev32', 'vrev64', 'vzip', 'vuzp', 'vtrn',
                            'vqadd', 'vqsub', 'vqmovn', 'vqmovun', 'vqdmulh', 'vqrdmulh', 'vaba',
                            'vabd', 'vabal', 'vabdl', 'vpaddl', 'vpadal', 'vshl', 'vshr', 'vshll'):
                    is_neon = True
                elif dt and dt[0] in 'isu' and dt[1:].isdigit():
                    is_neon = True
            if is_neon:
                hits.append((a, b, mode, how, ins.address, ins.mnemonic, ins.op_str))

    if hits:
        rep.fail('no-neon', '%s: %d NEON/Advanced SIMD instruction(s) in .text (build with -mfpu=vfpv3-d16); first at %s: %s %s' % (
            libname, len(hits), hex(hits[0][4]), hits[0][5], hits[0][6]))
        for h in hits[:16]:
            rep.out('    NEON %s (%s region %s-%s mode=%s): %s %s' % (
                hex(h[4]), h[3], hex(h[0]), hex(h[1]), h[2], h[5], h[6]))
    else:
        rep.ok('no-neon', '%s: 0 NEON/Advanced SIMD instructions in .text (%d regions: %d Thumb, %d ARM, %d data; %d instructions decoded; VFP scalar allowed)' % (
            libname, len(regions), n_thumb, n_arm, n_data, total_insns))


# ---------------------------------------------------------------------------------------------
# Allowlists (only guarded / unreachable / desugar-bridge references; see reasons)
# ---------------------------------------------------------------------------------------------

# Framework API > 17 allowlist for Termux (com.termux) code. Each entry matches a caller
# class+method (and optional class prefix for whole API-gated helper classes). Modes:
#   sdk_guard      - containing method must contain SDK_INT load + conditional branch (verified)
#   isolated       - whole class is an API-gated helper never loaded on API 17 (call sites guarded)
#   unreachable    - class is not in the manifest and never loaded on API 17
#   api26_override - method overrides an API 26 framework method / called only by framework on API 26+
APP_FRAMEWORK_ALLOW = [
    # sdk_guard entries
    ('Lcom/termux/app/RunCommandService;->buildNotification', 'Landroid/app/Notification$Builder;->setColor', 'sdk_guard', 'setColor is API 21; guarded SDK_INT >= LOLLIPOP'),
    ('Lcom/termux/app/RunCommandService;->onStartCommand', 'Lcom/termux/app/RunCommandService;->startForegroundService', 'sdk_guard', 'Context.startForegroundService is API 26; guarded SDK_INT >= O'),
    ('Lcom/termux/app/TermuxInstaller$2;->run', 'Landroid/content/Context;->getExternalFilesDirs', 'sdk_guard', 'getExternalFilesDirs is API 19; guarded SDK_INT >= KITKAT'),
    ('Lcom/termux/app/utils/CrashUtils;->getCrashReportsNotificationBuilder', 'Landroid/app/Notification$Builder;->setColor', 'sdk_guard', 'setColor is API 21; guarded SDK_INT >= LOLLIPOP'),
    ('Lcom/termux/app/utils/PluginUtils;->getPluginCommandErrorsNotificationBuilder', 'Landroid/app/Notification$Builder;->setColor', 'sdk_guard', 'setColor is API 21; guarded SDK_INT >= LOLLIPOP'),
    ('Lcom/termux/app/TermuxService;->buildNotification', 'Landroid/app/Notification$Builder;->setColor', 'sdk_guard', 'setColor is API 21; guarded SDK_INT >= LOLLIPOP'),
    ('Lcom/termux/app/TermuxService;->actionAcquireWakeLock', 'Landroid/os/PowerManager;->isIgnoringBatteryOptimizations', 'sdk_guard', 'isIgnoringBatteryOptimizations is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/shared/packages/PackageUtils;->getProfileOwnerPackageNameForUser', 'Landroid/app/admin/DevicePolicyManager;->isProfileOwnerApp', 'sdk_guard', 'isProfileOwnerApp is API 21; guarded SDK_INT >= LOLLIPOP'),
    ('Lcom/termux/shared/packages/PermissionUtils;->checkDisplayOverOtherAppsPermission', 'Landroid/provider/Settings;->canDrawOverlays', 'sdk_guard', 'canDrawOverlays is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/shared/packages/PermissionUtils;->checkIfBatteryOptimizationsDisabled', 'Landroid/os/PowerManager;->isIgnoringBatteryOptimizations', 'sdk_guard', 'isIgnoringBatteryOptimizations is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/shared/packages/PermissionUtils;->requestPermissions', 'Landroid/app/Activity;->requestPermissions', 'sdk_guard', 'Activity.requestPermissions is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/shared/terminal/io/BellHandler$1;->run', 'Landroid/os/VibrationEffect', 'sdk_guard', 'VibrationEffect/vibrate(VibrationEffect) is API 26; guarded SDK_INT >= O'),
    # BellHandler calls vibrate(VibrationEffect) and createOneShot; both guarded SDK_INT >= O
    ('Lcom/termux/shared/terminal/io/BellHandler$1;->run', 'Landroid/os/Vibrator;->vibrate(Landroid/os/VibrationEffect;)', 'sdk_guard', 'vibrate(VibrationEffect) is API 26; guarded SDK_INT >= O'),
    ('Lcom/termux/shared/activities/ReportActivity;->onBackPressed', 'Lcom/termux/shared/activities/ReportActivity;->finishAndRemoveTask', 'sdk_guard', 'Activity.finishAndRemoveTask is API 21; guarded SDK_INT >= LOLLIPOP'),
    ('Lcom/termux/shared/termux/AndroidUtils;->getDeviceInfoMarkdownString', 'Landroid/os/Build;->SUPPORTED_', 'sdk_guard', 'Build.SUPPORTED_*ABIS are API 21; guarded SDK_INT >= LOLLIPOP'),
    ('Lcom/termux/shared/view/KeyboardUtils;->isSoftKeyboardVisible', 'Landroid/view/View;->getRootWindowInsets', 'sdk_guard', 'getRootWindowInsets is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/shared/view/ViewUtils;->getWindowAndViewRects', 'Landroid/app/Activity;->isInMultiWindowMode', 'sdk_guard', 'isInMultiWindowMode is API 24; guarded SDK_INT >= N'),
    ('Lcom/termux/shared/view/ViewUtils;->getWindowAndViewRects', 'Landroidx/appcompat/app/AppCompatActivity;->isInMultiWindowMode', 'sdk_guard', 'inherited Activity.isInMultiWindowMode is API 24; guarded SDK_INT >= N'),
    ('Lcom/termux/view/GestureAndScaleRecognizer;-><init>', 'Landroid/view/ScaleGestureDetector;->setQuickScaleEnabled', 'sdk_guard', 'setQuickScaleEnabled is API 19; guarded SDK_INT >= KITKAT'),
    ('Lcom/termux/view/TerminalRenderer;->drawTextRun', 'Landroid/graphics/Canvas;->drawTextRun', 'sdk_guard', 'drawTextRun is API 23; guarded SDK_INT >= M with drawText fallback'),
    ('Lcom/termux/view/TerminalView$3;->run', 'Landroid/view/ActionMode;->hide', 'sdk_guard', 'ActionMode.hide is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/view/TerminalView;->hideFloatingToolbar', 'Landroid/view/ActionMode;->hide', 'sdk_guard', 'ActionMode.hide is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/view/TerminalView;->isFromSourceCompat', 'Landroid/view/MotionEvent;->isFromSource', 'sdk_guard', 'isFromSource is API 18; guarded SDK_INT >= JELLY_BEAN_MR2 with source-bit fallback'),
    ('Lcom/termux/view/TerminalView;->isButtonPressedCompat', 'Landroid/view/MotionEvent;->isButtonPressed', 'sdk_guard', 'isButtonPressed is API 21; guarded SDK_INT >= LOLLIPOP with getButtonState fallback'),
    ('Lcom/termux/app/terminal/TermuxTerminalViewClient;->isFromSourceCompat', 'Landroid/view/InputEvent;->isFromSource', 'sdk_guard', 'isFromSource is API 18; guarded SDK_INT >= JELLY_BEAN_MR2 with source-bit fallback'),
    ('Lcom/termux/view/textselection/TextSelectionHandleView;->initHandle', 'Landroid/widget/PopupWindow;->setWindowLayoutType', 'sdk_guard', 'setWindowLayoutType is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/view/textselection/TextSelectionHandleView;->initHandle', 'Landroid/widget/PopupWindow;->setEnterTransition', 'sdk_guard', 'setEnterTransition is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/view/textselection/TextSelectionHandleView;->initHandle', 'Landroid/widget/PopupWindow;->setExitTransition', 'sdk_guard', 'setExitTransition is API 23; guarded SDK_INT >= M'),
    ('Lcom/termux/view/TerminalView;->cancelRequestAutoFill', 'Landroid/view/autofill/', 'sdk_guard', 'AutofillManager is API 26; guarded SDK_INT >= O'),
    ('Lcom/termux/view/TerminalView;->getAutoFillManagerService', 'Landroid/view/autofill/', 'sdk_guard', 'AutofillManager is API 26; guarded SDK_INT >= O'),
    ('Lcom/termux/view/TerminalView;->getAutoFillManagerService', 'Landroid/content/Context;->getSystemService(Ljava/lang/Class;)', 'sdk_guard', 'getSystemService(Class) is API 23; guarded SDK_INT >= O'),
    ('Lcom/termux/view/TerminalView;->isAutoFillEnabled', 'Landroid/view/autofill/', 'sdk_guard', 'AutofillManager is API 26; guarded SDK_INT >= O'),
    ('Lcom/termux/view/TerminalView;->requestAutoFill', 'Landroid/view/autofill/', 'sdk_guard', 'AutofillManager is API 26; guarded SDK_INT >= O'),
    # api26_override entries (framework-only overrides, never invoked on API 17)
    ('Lcom/termux/view/TerminalView;->autofill', 'Landroid/view/autofill/', 'api26_override', 'View.autofill(AutofillValue) override added in API 26; framework never calls it on API 17'),
    ('Lcom/termux/view/TerminalView;->getAutofillValue', 'Landroid/view/autofill/', 'api26_override', 'View.getAutofillValue() override added in API 26; framework never calls it on API 17'),
    # isolated API-gated helper classes (never loaded below their API level; call sites guarded)
    ('Lcom/termux/app/terminal/Api20WindowInsetsHelper', '', 'isolated', 'API 20 helper; only loaded when SDK_INT >= KITKAT_WATCH (TermuxActivity.onCreate guard)'),
    ('Lcom/termux/app/terminal/Api21SoundPoolHelper', '', 'isolated', 'API 21 helper; only loaded when SDK_INT >= LOLLIPOP (TermuxTerminalSessionClient guard)'),
    ('Lcom/termux/shared/notification/NotificationChannelHelper', '', 'isolated', 'API 26 helper; only loaded when SDK_INT >= O (NotificationUtils guards)'),
    ('Lcom/termux/view/textselection/Api23ActionModeHelper', '', 'isolated', 'API 23 helper; only loaded when SDK_INT >= M (TextSelectionCursorController guard)'),
    # unreachable on API 17
    ('Lcom/termux/filepicker/TermuxDocumentsProvider', '', 'unreachable', 'API 19 DocumentsProvider; removed from AndroidManifest, never loaded on API 17'),
]

# Unresolved Java library refs allowed outside com.termux. These only occur in unexecuted
# platform-API bridges (desugar wrappers, AndroidX overrides of Java 8 Collection/Stream/
# Comparator methods, or java.nio.file code isolated behind SDK_INT >= O).
JAVA_ALLOW_APP = [
    # caller class, symbol regex, reason
    (r'^Lcom/termux/shared/file/FileUtilsApi26;', r'^Ljava/nio/file/', 'java.nio.file is API 26; FileUtilsApi26 calls are guarded by SDK_INT >= O in FileUtils'),
    (r'^Lcom/termux/shared/file/FileUtilsApi26;', r'^Ljava/io/File;->toPath', 'File.toPath is API 26; FileUtilsApi26 is only called when SDK_INT >= O'),
    (r'^Lcom/google/common/io/MoreFiles', r'^Ljava/nio/', 'Guava MoreFiles NIO code; only called from FileUtilsApi26 (SDK_INT >= O)'),
    (r'^Lcom/google/common/io/InsecureRecursiveDeleteException;', r'^Ljava/nio/', 'Guava MoreFiles exception; only reachable from FileUtilsApi26'),
    (r'^Lcom/google/common/io/MoreFiles', r'^Ljava/io/File;->toPath', 'Guava MoreFiles NIO code; only called from FileUtilsApi26'),
]

JAVA_ALLOW_ANY = [
    # caller class regex, reason
    (r'^Lorg/lsposed/hiddenapibypass/', 'Android P+ hidden-API bypass library; only invoked from ReflectionUtils behind SDK_INT >= P'),
    (r'^Lcom/google/common/io/(CharSource|ByteSource)', 'Guava 24.1-jre dead code (only referenced inside Guava itself; app uses Strings/ImmutableBiMap/Primitives/Joiner/MoreFiles)'),
    (r'^Lcom/google/common/util/concurrent/(FuturesGetChecked|ServiceManager)', 'Guava 24.1-jre dead code (only referenced inside Guava itself; not called by app/AndroidX/Markwon)'),
    (r'^Landroidx/documentfile/provider/(DocumentsContractApi19|TreeDocumentFile)', 'AndroidX DocumentFile API 19+ helper; not called by Termux code'),
    (r'^Landroidx/core/telephony/mbms/MbmsHelper', 'AndroidX API 28 telephony helper; not called by Termux code'),
]

MAIN_DEX_ALLOW = [
    (r'^Landroidx/core/app/CoreComponentFactory', 'android:appComponentFactory is API 28; ignored on API 17, class never loaded'),
]


# ---------------------------------------------------------------------------------------------
# Audit implementation
# ---------------------------------------------------------------------------------------------

class Report:
    def __init__(self):
        self.lines = []
        self.fails = []

    def out(self, s=''):
        self.lines.append(s)
        print(s)

    def fail(self, check, msg):
        self.fails.append((check, msg))
        self.out('FAIL [%s] %s' % (check, msg))

    def ok(self, check, msg):
        self.out('PASS [%s] %s' % (check, msg))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--apk', required=True)
    ap.add_argument('--api17-jar', required=True)
    ap.add_argument('--report', default=None)
    args = ap.parse_args()

    rep = Report()
    apk_path = args.apk
    raw_apk = open(apk_path, 'rb').read()
    sha256 = hashlib.sha256(raw_apk).hexdigest()
    rep.out('# API 17 (Android 4.2.2) APK audit')
    rep.out('apk=%s size=%d sha256=%s' % (apk_path, len(raw_apk), sha256))
    z = zipfile.ZipFile(apk_path)
    names = z.namelist()
    api = ApiJar(args.api17_jar)
    rep.out('api17_jar=%s classes=%d' % (os.path.basename(args.api17_jar), len(api.classes)))
    rep.out()

    # ---------------- APK structure / manifest ----------------
    rep.out('== APK / manifest checks ==')
    required_sigs = [n for n in names if n.startswith('META-INF/') and n.upper().endswith('.SF')]
    sig_blocks = [n for n in names if n.startswith('META-INF/') and n.upper().endswith(('.RSA', '.DSA', '.EC'))]
    if required_sigs and sig_blocks:
        rep.ok('v1-signature', 'JAR v1 signature entries present: %s, %s' % (required_sigs[0], sig_blocks[0]))
    else:
        rep.fail('v1-signature', 'missing META-INF/*.SF or signature block (v1 JAR signature required for API 17)')

    libs = [n for n in names if n.startswith('lib/') and n.endswith('.so')]
    abis = sorted(set(n.split('/')[1] for n in libs))
    if abis == ['armeabi-v7a'] and 'lib/armeabi-v7a/libtermux.so' in libs:
        rep.ok('native-abis', 'native libraries present only for armeabi-v7a: %s' % ', '.join(n.split('/')[-1] for n in libs))
    else:
        rep.fail('native-abis', 'unexpected native libs/ABIs: %s' % libs)

    for libname in ('lib/armeabi-v7a/libtermux.so', 'lib/armeabi-v7a/libtermux-bootstrap.so'):
        if libname in names:
            libblob = z.read(libname)
            ei = elf_android_api(libblob)
            if ei.get('ok') and ei.get('api') == 17 and ei.get('machine') == 40 and ei.get('elf32'):
                rep.ok('elf', '%s: ELF32 ARM, .note.android.ident API level 17' % libname)
            else:
                rep.fail('elf', '%s: expected ELF32 ARM API level 17 note, got %s' % (libname, ei))
            audit_elf_neon(libblob, libname, rep)
        elif libname.endswith('libtermux.so'):
            rep.fail('elf', 'missing %s' % libname)

    manifest = z.read('AndroidManifest.xml')
    elems = []
    cur = None
    for ev in parse_axml(manifest):
        if ev[0] == 'start':
            elems.append(ev)
    uses_sdk = [e for e in elems if e[1] == 'uses-sdk']
    app = [e for e in elems if e[1] == 'application']
    roots = [e for e in elems if e[1] == 'manifest']
    min_sdk = uses_sdk[0][2].get('minSdkVersion') if uses_sdk else None
    target_sdk = uses_sdk[0][2].get('targetSdkVersion') if uses_sdk else None
    pkg = roots[0][2].get('package') if roots else None
    rep.out('manifest: package=%s minSdkVersion=%s targetSdkVersion=%s' % (pkg, min_sdk, target_sdk))
    if min_sdk == 17:
        rep.ok('minSdk', 'minSdkVersion == 17')
    else:
        rep.fail('minSdk', 'minSdkVersion is %r, expected 17' % (min_sdk,))
    if target_sdk == 28:
        rep.ok('targetSdk', 'targetSdkVersion == 28')
    else:
        rep.fail('targetSdk', 'targetSdkVersion is %r, expected 28' % (target_sdk,))

    if app:
        a = app[0][2]
        app_name = a.get('name', '')
        resolved_app = pkg + app_name if app_name.startswith('.') else app_name
        rep.out('application: name=%s largeHeap=%s theme=%s appComponentFactory=%s' % (
            resolved_app, a.get('largeHeap'), a.get('theme'), a.get('appComponentFactory')))
        if resolved_app == 'com.termux.app.TermuxApplication':
            rep.ok('application', 'application class is TermuxApplication')
        else:
            rep.fail('application', 'unexpected application class %r' % resolved_app)
        if a.get('largeHeap') is True:
            rep.ok('largeHeap', 'android:largeHeap="true" (headroom for 13 MB bootstrap byte[] on 1 GB RAM)')
        else:
            rep.fail('largeHeap', 'android:largeHeap="true" missing in <application>')
    else:
        rep.fail('application', 'no <application> element in manifest')

    bad_components = [e for e in elems if e[1] in ('provider', 'activity', 'service', 'receiver')
                      and 'TermuxDocumentsProvider' in str(e[2].get('name', ''))]
    if bad_components:
        rep.fail('components', 'manifest references API 19 TermuxDocumentsProvider: %s' % bad_components)
    else:
        rep.ok('components', 'no API 19 DocumentsProvider declared in manifest')

    perms = [e[2].get('name') for e in elems if e[1] == 'uses-permission']
    if 'android.permission.WRITE_EXTERNAL_STORAGE' in perms:
        rep.ok('permissions', 'WRITE_EXTERNAL_STORAGE declared (install-time granted on API 17)')
    else:
        rep.fail('permissions', 'WRITE_EXTERNAL_STORAGE not declared (storage symlinks/crash logs need it on API 17)')
    rep.out()

    # ---------------- DEX parsing ----------------
    rep.out('== DEX / Dalvik checks ==')
    dex_names = sorted(n for n in names if re.match(r'^classes\d*\.dex$', n))
    dexs = []
    for n in dex_names:
        dexs.append(Dex(n, z.read(n)))
    if not dexs or 'classes.dex' not in dex_names:
        rep.fail('dex', 'no classes.dex in APK')
        return finish(rep, args)
    for d in dexs:
        ok = d.magic_ok and d.version == '035' and d.adler_ok and d.sha1_ok
        msg = '%s: version=%s classes=%d methods=%d size=%d adler_ok=%s sha1_ok=%s bad_opcodes=%s call_site_ids=%d method_handles=%d iface_code_methods=%d' % (
            d.name, d.version, len(d.classes), len(d.methods), d.size, d.adler_ok, d.sha1_ok,
            d.bad_opcodes or {}, d.call_site_ids, d.method_handles, len(d.iface_code_methods))
        rep.out(msg)
        if not (d.magic_ok and d.version == '035' and d.adler_ok and d.sha1_ok):
            rep.fail('dex', '%s is not a valid DEX 035 file' % d.name)
        if d.call_site_ids or d.method_handles:
            rep.fail('dex', '%s contains call_site_ids/method_handles (invoke-custom not supported by Dalvik)' % d.name)
        if d.bad_opcodes:
            rep.fail('dex', '%s contains unsupported opcodes >= 0xfa: %s' % (d.name, d.bad_opcodes))
        if d.iface_code_methods:
            rep.fail('dex', '%s contains concrete interface methods (default/static interface methods not supported on API 17): %s' % (d.name, d.iface_code_methods[:5]))
    rep.ok('dex-version', '%d dex file(s), all valid DEX 035, no invoke-custom/polymorphic/method-handle, no default interface methods' % len(dexs))

    defined = {}
    defs = {}       # class -> set(method sig)
    field_defs = {} # class -> set(field sig)
    for d in dexs:
        for c in d.classes:
            defined.setdefault(c['name'], (d, c))
            ms = defs.setdefault(c['name'], set())
            for m in c['methods']:
                r, ps = m['proto']
                ms.add(m['name'] + '(' + ''.join(ps) + ')' + r)
            fs = field_defs.setdefault(c['name'], set())
            for fi in c['fields']:
                if fi < len(d.fields):
                    fs.add(d.field_sig(fi))

    def dex_chain(cname):
        seen = []
        cur = cname
        while cur and cur in defined and cur not in seen:
            seen.append(cur)
            cur = defined[cur][1]['super']
        return seen, cur

    def resolve_member(owner, sig, kind):
        """Resolve a member reference.
        Returns (status, ancestor):
          'dex'    - defined in a dex class/interface in the owner's hierarchy
          'api17'  - inherited from an external class/interface present in API 17
          'fw'     - missing on API 17, external framework ancestor
          'java'   - missing on API 17, external java.*/javax.* ancestor
          None     - external non-platform ancestor (AndroidX/third-party), not judged here
        """
        holders = defs if kind == 'call' else field_defs
        seen = set()
        stack = [owner]
        ext = []
        while stack:
            cur = stack.pop()
            if not cur or cur in seen:
                continue
            seen.add(cur)
            if cur in defined:
                if sig in holders.get(cur, ()):
                    return ('dex', None)
                c0 = defined[cur][1]
                if c0['super']:
                    stack.append(c0['super'])
                stack.extend(c0['interfaces'])
            else:
                ext.append(cur)
        for e in ext:
            if (e.startswith(FW_PREFIX) or e.startswith(JAVA_PREFIX)):
                if kind == 'call' and api.has_method(e, sig):
                    return ('api17', e)
                if kind == 'field' and api.has_field(e, sig):
                    return ('api17', e)
        for e in ext:
            if e != 'Ljava/lang/Object;' and e.startswith(FW_PREFIX):
                return ('fw', e)
        for e in ext:
            if e != 'Ljava/lang/Object;' and e.startswith(JAVA_PREFIX):
                return ('java', e)
        return (None, None)

    # main dex / multidex checks
    main = [d for d in dexs if d.name == 'classes.dex'][0]
    main_names = set(c['name'] for c in main.classes)
    need_main = ['Lcom/termux/app/TermuxApplication;', 'Landroidx/multidex/MultiDex;', 'Landroidx/multidex/MultiDexExtractor;']
    missing = [n for n in need_main if n not in main_names]
    if missing:
        rep.fail('multidex', 'main dex classes.dex missing: %s' % missing)
    else:
        rep.ok('multidex', 'main dex contains TermuxApplication, MultiDex, MultiDexExtractor')
    ta = [c for c in main.classes if c['name'] == 'Lcom/termux/app/TermuxApplication;']
    install_ok = False
    if ta:
        for m in ta[0]['methods']:
            if m['name'] == 'attachBaseContext' and m['code_off']:
                for kind, idx, op in m['refs']:
                    if kind == 'call' and idx < len(main.methods):
                        o, n, (r, ps) = main.methods[idx]
                        if o == 'Landroidx/multidex/MultiDex;' and n == 'install':
                            install_ok = True
    if install_ok:
        rep.ok('multidex', 'TermuxApplication.attachBaseContext() calls MultiDex.install()')
    else:
        rep.fail('multidex', 'MultiDex.install() call not found in TermuxApplication.attachBaseContext()')

    # ---------------- Reference scanning ----------------
    JAVA_PREFIX = ('Ljava/', 'Ljavax/')
    FW_PREFIX = ('Landroid/', 'Ldalvik/')

    java_unresolved = {}   # (caller_class, caller_method, symbol) -> info
    fw_unresolved = {}     # (caller_class, caller_method, symbol) -> info
    dex_calls_to_fileutilsapi = []  # (caller_class, caller_method, has_guard)

    def classify_owner(owner):
        if owner.startswith(FW_PREFIX):
            return 'fw'
        if owner.startswith(JAVA_PREFIX):
            return 'java'
        return None

    for d in dexs:
        for c in d.classes:
            cn = c['name']
            # class-level superclass/interfaces
            if cn.startswith('Lcom/termux/'):
                for sup in [c['super']] + c['interfaces']:
                    if sup and (sup.startswith(FW_PREFIX) or sup.startswith(JAVA_PREFIX)) and not api.has_class(sup):
                        fw_unresolved[(cn, '<class>', sup)] = {'has_guard': False, 'dex': d.name}
            for m in c['methods']:
                if not m['code_off']:
                    continue
                caller = cn + '->' + m['name']
                for kind, idx, op in m['refs']:
                    if kind == 'call':
                        if idx >= len(d.methods):
                            continue
                        o, n, (r, ps) = d.methods[idx]
                        sig = n + '(' + ''.join(ps) + ')' + r
                        sym = o + '->' + sig
                        if o == 'Lcom/termux/shared/file/FileUtilsApi26;' and cn.endswith('FileUtils;'):
                            dex_calls_to_fileutilsapi.append((caller, m.get('has_guard', False)))
                        if o in defined:
                            status, anc = resolve_member(o, sig, 'call')
                            if status in ('dex', 'api17'):
                                continue
                            if status in ('fw', 'java'):
                                key = (cn, caller, sym)
                                rec = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': anc,
                                       'proto_missing': any(t.startswith(('Ljava/util/function/', 'Ljava/util/stream/', 'Ljava/time/', 'Ljava/util/Optional', 'Ljava/util/Spliterator', 'Ljava/util/PrimitiveIterator')) for t in [r] + list(ps))}
                                if status == 'fw':
                                    fw_unresolved[key] = rec
                                else:
                                    java_unresolved[key] = rec
                        elif o.startswith(FW_PREFIX):
                            if not api.has_method(o, sig):
                                fw_unresolved[(cn, caller, sym)] = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': None}
                        elif o.startswith(JAVA_PREFIX):
                            if not api.has_method(o, sig):
                                java_unresolved[(cn, caller, sym)] = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': None, 'proto_missing': any(t.startswith(('Ljava/util/function/', 'Ljava/util/stream/', 'Ljava/time/', 'Ljava/util/Optional', 'Ljava/util/Spliterator', 'Ljava/util/PrimitiveIterator')) for t in [r] + list(ps))}
                    elif kind == 'field':
                        if idx >= len(d.fields):
                            continue
                        o, t, n = d.fields[idx]
                        sig = n + ':' + t
                        sym = o + '->' + sig
                        if o in defined:
                            status, anc = resolve_member(o, sig, 'field')
                            if status in ('dex', 'api17'):
                                continue
                            if status in ('fw', 'java'):
                                key = (cn, caller, sym)
                                rec = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': anc, 'proto_missing': False}
                                if status == 'fw':
                                    fw_unresolved[key] = rec
                                else:
                                    java_unresolved[key] = rec
                        elif o.startswith(FW_PREFIX):
                            if not api.has_field(o, sig):
                                fw_unresolved[(cn, caller, sym)] = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': None}
                        elif o.startswith(JAVA_PREFIX):
                            if not api.has_field(o, sig):
                                java_unresolved[(cn, caller, sym)] = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': None, 'proto_missing': False}
                    elif kind == 'type':
                        if idx >= len(d.types):
                            continue
                        t = d.types[idx]
                        base = t
                        while base.startswith('['):
                            base = base[1:]
                        if not base.startswith('L'):
                            continue
                        if base in defined or api.has_class(base):
                            continue
                        if base.startswith(FW_PREFIX):
                            fw_unresolved[(cn, caller, base)] = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': None}
                        elif base.startswith(JAVA_PREFIX):
                            java_unresolved[(cn, caller, base)] = {'has_guard': m.get('has_guard', False), 'dex': d.name, 'anc': None, 'proto_missing': False}

    # ---------------- Java library API > 17 scan ----------------
    rep.out()
    rep.out('== Java library API > 17 scan ==')
    total_java_sites = len(java_unresolved)
    cats = {'desugar_runtime': [], 'library_signature_bridge': [], 'library_sdk_guarded': [],
            'library_api_gated': [], 'app_allowlisted': [], 'library_allowlisted': [], 'unexpected': []}
    for (cn, caller, sym), info in sorted(java_unresolved.items()):
        if cn.startswith('Lj$/'):
            cats['desugar_runtime'].append((caller, sym))
            continue
        matched = False
        for pat, spat, _reason in JAVA_ALLOW_APP:
            if re.search(pat, cn) and re.search(spat, sym):
                cats['app_allowlisted'].append((caller, sym))
                matched = True
                break
        if matched:
            continue
        any_ok = False
        for pat, _reason in JAVA_ALLOW_ANY:
            if re.search(pat, cn):
                cats['library_allowlisted'].append((caller, sym))
                any_ok = True
                break
        if any_ok:
            continue
        if cn.startswith('Lcom/termux/'):
            cats['unexpected'].append((caller, sym))
            continue
        # library bridge: D8 wrapper conversion inside an override method whose signature uses a
        # missing Java 8+ type, or inside an API-gated *ApiNN* / *ImplNN* helper class.
        if info.get('proto_missing'):
            cats['library_signature_bridge'].append((caller, sym))
        elif info.get('has_guard'):
            cats['library_sdk_guarded'].append((caller, sym))
        elif re.search(r'(Api\d+|Impl\d+|\$r8\$)', cn):
            cats['library_api_gated'].append((caller, sym))
        else:
            cats['unexpected'].append((caller, sym))

    # Verify FileUtils gates every FileUtilsApi26 call behind SDK_INT >= O.
    bad_gates = [caller for caller, guarded in dex_calls_to_fileutilsapi if not guarded]
    if not bad_gates:
        rep.ok('nio-file-gating', 'all %d FileUtils->FileUtilsApi26 call sites contain an SDK_INT branch' % len(dex_calls_to_fileutilsapi))
    else:
        rep.fail('nio-file-gating', 'unguarded FileUtilsApi26 calls: %s' % bad_gates)

    rep.out('java_api>17_sites_total=%d' % total_java_sites)
    rep.out('  desugar_runtime(j$ wrappers/conversions, unreachable on API 17)=%d' % len(cats['desugar_runtime']))
    rep.out('  library_signature_bridge(AndroidX/Guava platform-API overrides, not invoked on API 17)=%d' % len(cats['library_signature_bridge']))
    rep.out('  library_sdk_guarded(third-party method has SDK_INT check + branch)=%d' % len(cats['library_sdk_guarded']))
    rep.out('  library_api_gated(third-party *ApiNN*/*ImplNN* helper classes)=%d' % len(cats['library_api_gated']))
    rep.out('  app_allowlisted(FileUtilsApi26/MoreFiles java.nio.file, SDK_INT >= O gated)=%d' % len(cats['app_allowlisted']))
    rep.out('  library_allowlisted(HiddenApiBypass/Guava dead code/DocumentFile/MbmsHelper)=%d' % len(cats['library_allowlisted']))
    rep.out('  unexpected=%d' % len(cats['unexpected']))
    if cats['unexpected']:
        for caller, sym in cats['unexpected'][:40]:
            rep.out('    UNEXPECTED JAVA>17: %s calls %s' % (caller, sym))
        rep.fail('java-api', '%d unexpected Java API > 17 references' % len(cats['unexpected']))
    else:
        rep.ok('java-api', 'no unexpected java.*/javax.* API > 17 references (all remaining are desugar/library bridges or SDK >= 26 gated NIO)')

    # ---------------- Framework API > 17 scan ----------------
    rep.out()
    rep.out('== Framework API > 17 scan (android.* / dalvik.*) ==')
    app_fw = {}
    third_fw = {}
    for (cn, caller, sym), info in fw_unresolved.items():
        if cn.startswith('Lcom/termux/'):
            app_fw[(cn, caller, sym)] = info
        else:
            third_fw[(cn, caller, sym)] = info

    rep.out('framework_api>17: app_sites=%d third_party_sites=%d total_unique_symbols=%d' % (
        len(app_fw), len(third_fw), len(set(k[2] for k in list(app_fw) + list(third_fw)))))

    def match_allow(cn, caller, sym):
        cn_norm = cn[:-1] if cn.endswith(';') else cn
        for ac, asym, mode, reason in APP_FRAMEWORK_ALLOW:
            if '->' in ac:
                if not (caller == ac or cn == ac):
                    continue
            else:
                if not (cn_norm == ac or cn_norm.startswith(ac + '$')):
                    continue
            if sym.startswith(asym):
                return (ac, asym, mode, reason)
        return None

    used_allow = set()
    app_unallow = []
    app_guard_fail = []
    for (cn, caller, sym), info in sorted(app_fw.items()):
        m = match_allow(cn, caller, sym)
        if not m:
            app_unallow.append((caller, sym))
            continue
        used_allow.add(m)
        if m[2] == 'sdk_guard' and not info.get('has_guard'):
            app_guard_fail.append((caller, sym))
        elif m[2] == 'api26_override' and info.get('has_guard'):
            pass
    stale = [x for x in APP_FRAMEWORK_ALLOW if x not in used_allow]
    if app_unallow:
        for caller, sym in app_unallow:
            rep.out('    UNALLOWLISTED APP FRAMEWORK>17: %s calls %s' % (caller, sym))
        rep.fail('framework-api', '%d unallowlisted framework API > 17 references in Termux code' % len(app_unallow))
    else:
        rep.ok('framework-api', 'all %d framework API > 17 references in Termux code are allowlisted (guarded/isolated/unreachable)' % len(app_fw))
    if app_guard_fail:
        for caller, sym in app_guard_fail:
            rep.out('    MISSING SDK GUARD: %s calls %s' % (caller, sym))
        rep.fail('framework-guards', '%d allowlisted sdk_guard sites lack an SDK_INT check + branch in bytecode' % len(app_guard_fail))
    else:
        rep.ok('framework-guards', 'all allowlisted sdk_guard sites contain SDK_INT check + conditional branch in bytecode')
    if stale:
        for ac, asym, mode, _r in stale:
            rep.out('    STALE ALLOWLIST ENTRY (no matching ref in APK): %s %s (%s)' % (ac, asym, mode))
        rep.fail('allowlist-stale', '%d stale APP_FRAMEWORK_ALLOW entries; remove them' % len(stale))
    else:
        rep.ok('allowlist-fresh', 'no stale APP_FRAMEWORK_ALLOW entries')

    # main dex third-party refs must be allowlisted
    main_unallow = []
    for (cn, caller, sym), info in sorted(third_fw.items()):
        if info.get('dex') != 'classes.dex':
            continue
        ok = any(re.search(pat, cn) for pat, _r in MAIN_DEX_ALLOW)
        if not ok:
            main_unallow.append((caller, sym))
    if main_unallow:
        for caller, sym in main_unallow[:20]:
            rep.out('    UNALLOWLISTED MAIN-DEX FRAMEWORK>17: %s calls %s' % (caller, sym))
        rep.fail('main-dex-framework', '%d unallowlisted third-party framework API > 17 refs in main dex' % len(main_unallow))
    else:
        rep.ok('main-dex-framework', 'all third-party framework API > 17 refs in main dex are allowlisted (CoreComponentFactory: API 28 attr only)')

    # report third-party counts by package (informational)
    pkgs = {}
    for (cn, caller, sym), info in third_fw.items():
        if cn.startswith('Landroidx/'):
            p = 'androidx'
        elif cn.startswith('Lcom/google/android/material/'):
            p = 'material'
        elif cn.startswith('Lio/noties/'):
            p = 'markwon'
        elif cn.startswith('Lcom/google/'):
            p = 'guava'
        elif cn.startswith('Landroid/support/'):
            p = 'support-shim'
        else:
            p = 'other'
        rec = pkgs.setdefault(p, [0, 0, 0])
        rec[0] += 1
        if info.get('has_guard'):
            rec[1] += 1
        else:
            rec[2] += 1
    for p in sorted(pkgs):
        tot, g, ng = pkgs[p]
        rep.out('  third-party package %-13s sites=%-5d sdk_guard_in_method=%-5d no_guard_in_method=%-5d (library minSdk<=17; version checks inside library classes)' % (p, tot, g, ng))
    rep.out()

    # ---------------- Summary ----------------
    rep.out('== Summary ==')
    rep.out('blocking_failures=%d' % len(rep.fails))
    if rep.fails:
        for chk, msg in rep.fails:
            rep.out('  FAIL %s: %s' % (chk, msg))
    else:
        rep.out('RESULT: PASS - APK is statically API 17 safe per audit rules')

    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        with open(args.report, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(rep.lines) + '\n')
        print('report written to %s' % args.report)
    return 0 if not rep.fails else 1


def finish(rep, args):
    rep.out('== Summary ==')
    rep.out('blocking_failures=%d' % len(rep.fails))
    if args.report:
        with open(args.report, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(rep.lines) + '\n')
    return 1


if __name__ == '__main__':
    sys.exit(main())
