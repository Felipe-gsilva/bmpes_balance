"""Pure-Python PES 2021 save/EDIT encrypter and decrypter (in-memory)."""

import struct

MASTER_KEY_PES21 = bytes([
    0x90, 0x61, 0xD8, 0x66, 0x43, 0x77, 0x24, 0xF8,
    0x92, 0xBA, 0xB8, 0x71, 0x21, 0xC7, 0x60, 0x63,
    0xF0, 0x91, 0x9A, 0x7D, 0xED, 0x47, 0x80, 0xDE,
    0x51, 0xF5, 0xDD, 0xD1, 0x08, 0xFE, 0x32, 0x84,
    0xF5, 0x09, 0x92, 0x00, 0xB2, 0x3E, 0x88, 0x9F,
    0xEB, 0x24, 0x43, 0x05, 0x58, 0x76, 0x00, 0x22,
    0x9B, 0xFE, 0xEC, 0xF6, 0x50, 0x00, 0x29, 0xD3,
    0x42, 0x75, 0x50, 0xB9, 0xEC, 0xD2, 0xF6, 0x75,
])


class MT19937:
    N = 624
    M = 397
    MATRIX_A = 0x9908B0DF
    UPPER_MASK = 0x80000000
    LOWER_MASK = 0x7FFFFFFF

    def __init__(self, init_key: list[int]):
        self.mt = [0] * self.N
        self.mti = self.N + 1
        self._init_by_array(init_key)

    def _init_genrand(self, s: int) -> None:
        mt = self.mt
        mt[0] = s & 0xFFFFFFFF
        for mti in range(1, self.N):
            mt[mti] = (1812433253 * (mt[mti - 1] ^ (mt[mti - 1] >> 30)) + mti) & 0xFFFFFFFF
        self.mti = self.N

    def _init_by_array(self, init_key: list[int]) -> None:
        self._init_genrand(19650218)
        mt = self.mt
        key_length = len(init_key)
        i, j = 1, 0
        for _ in range(max(self.N, key_length)):
            mt[i] = ((mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >> 30)) * 1664525)) + init_key[j] + j) & 0xFFFFFFFF
            i += 1
            j += 1
            if i >= self.N:
                mt[0] = mt[self.N - 1]
                i = 1
            if j >= key_length:
                j = 0
        for _ in range(self.N - 1):
            mt[i] = ((mt[i] ^ ((mt[i - 1] ^ (mt[i - 1] >> 30)) * 1566083941)) - i) & 0xFFFFFFFF
            i += 1
            if i >= self.N:
                mt[0] = mt[self.N - 1]
                i = 1
        mt[0] = 0x80000000

    def _twist(self) -> None:
        mt = self.mt
        N, M = self.N, self.M
        UPPER, LOWER, MAT_A = self.UPPER_MASK, self.LOWER_MASK, self.MATRIX_A
        for kk in range(N - M):
            y = (mt[kk] & UPPER) | (mt[kk + 1] & LOWER)
            mt[kk] = mt[kk + M] ^ (y >> 1) ^ (MAT_A if (y & 1) else 0)
        for kk in range(N - M, N - 1):
            y = (mt[kk] & UPPER) | (mt[kk + 1] & LOWER)
            mt[kk] = mt[kk + (M - N)] ^ (y >> 1) ^ (MAT_A if (y & 1) else 0)
        y = (mt[N - 1] & UPPER) | (mt[0] & LOWER)
        mt[N - 1] = mt[M - 1] ^ (y >> 1) ^ (MAT_A if (y & 1) else 0)
        self.mti = 0

    def genrand_int32(self) -> int:
        if self.mti >= self.N:
            self._twist()
        y = self.mt[self.mti]
        self.mti += 1
        y ^= (y >> 11)
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= (y >> 18)
        return y


def _ror(v: int, s: int) -> int:
    return ((v >> s) | (v << (32 - s))) & 0xFFFFFFFF


def _rol(v: int, s: int) -> int:
    return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF


def crypt_stream(key64: bytes, data: bytes) -> bytes:
    mt = MT19937(list(struct.unpack("<16I", key64)))
    c0, c1, c2, c3 = mt.genrand_int32(), mt.genrand_int32(), mt.genrand_int32(), mt.genrand_int32()
    out = bytearray(data)
    n_words = len(out) // 4
    for i in range(n_words):
        c4 = mt.genrand_int32()
        off = i * 4
        w = struct.unpack_from("<I", out, off)[0] ^ c4 ^ c3 ^ c2 ^ c1 ^ c0
        struct.pack_into("<I", out, off, w)
        c0, c1, c2, c3 = _ror(c1, 15), _rol(c2, 11), _rol(c3, 7), _ror(c4, 13)
    rem = len(out) & 3
    if rem:
        c4 = mt.genrand_int32()
        base = n_words * 4
        for j in range(rem):
            shift = 8 * (3 - j)
            out[base + j] ^= ((c4 >> shift) ^ (c3 >> shift) ^ (c2 >> shift) ^ (c1 >> shift) ^ (c0 >> shift)) & 0xFF
    return bytes(out)


def _xor_repeating(dest: bytearray, src: bytes) -> None:
    dlen = len(dest)
    for i, b in enumerate(src):
        dest[i % dlen] ^= b


def _xor_long_param(key: bytes, param: int) -> bytes:
    return struct.pack("<8Q", *(q ^ param for q in struct.unpack("<8Q", key)))


def _reverse_longs(data: bytes) -> bytes:
    out = bytearray(len(data))
    for i in range(0, len(data), 8):
        out[i : i + 8] = data[i : i + 8][::-1]
    return bytes(out)


def _crypt_header(enc_header: bytes, master_key: bytes) -> bytes:
    header_key = bytes(a ^ b for a, b in zip(enc_header[256:320], _reverse_longs(master_key)))
    crypted = bytearray(crypt_stream(header_key, enc_header))
    crypted[256:320] = enc_header[256:320]
    return bytes(crypted)


def _rolling_key(dec_enc_header: bytes) -> bytes:
    rk = bytearray(dec_enc_header[:64])
    _xor_repeating(rk, dec_enc_header[64:320])
    return bytes(rk)


def decrypt_pes21_bytes(blob: bytes, master_key: bytes = MASTER_KEY_PES21) -> dict[str, bytes]:
    enc_header = _crypt_header(blob[:320], master_key)
    rk = _rolling_key(enc_header)
    file_header = crypt_stream(_xor_long_param(rk, 208), blob[320:528])
    data_size, logo_size, desc_size, serial_len = struct.unpack_from("<4I", file_header, 64)
    serial_size = serial_len * 2
    expected = 320 + 208 + desc_size + logo_size + data_size + serial_size
    if expected != len(blob):
        raise ValueError(f"PES21 container size mismatch: expected {expected}, got {len(blob)}")
    pos = 528
    description = crypt_stream(_xor_long_param(rk, 0), blob[pos : pos + desc_size]); pos += desc_size
    logo = crypt_stream(_xor_long_param(rk, 1), blob[pos : pos + logo_size]); pos += logo_size
    data = crypt_stream(_xor_long_param(rk, 2), blob[pos : pos + data_size]); pos += data_size
    serial = crypt_stream(_xor_long_param(rk, 3), blob[pos : pos + serial_size])
    return {
        "enc_header": enc_header,
        "file_header": file_header,
        "description": description,
        "logo": logo,
        "data": data,
        "serial": serial,
    }


def encrypt_pes21_parts(parts: dict[str, bytes], master_key: bytes = MASTER_KEY_PES21) -> bytes:
    enc_header = parts["enc_header"]
    rk = _rolling_key(enc_header)
    file_header = parts["file_header"]
    return b"".join([
        _crypt_header(enc_header, master_key),
        crypt_stream(_xor_long_param(rk, len(file_header)), file_header),
        crypt_stream(_xor_long_param(rk, 0), parts["description"]),
        crypt_stream(_xor_long_param(rk, 1), parts["logo"]),
        crypt_stream(_xor_long_param(rk, 2), parts["data"]),
        crypt_stream(_xor_long_param(rk, 3), parts["serial"]),
    ])
