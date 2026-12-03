"""gmssl_shim.so 的冒烟测试：确认 C 底座在 guest 上可用，且算法自洽。"""
import ctypes
import os

SO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gmssl_shim.so")
lib = ctypes.CDLL(SO)

u8p = ctypes.POINTER(ctypes.c_uint8)
szp = ctypes.POINTER(ctypes.c_size_t)
csize = ctypes.c_size_t


def buf(n):
    return (ctypes.c_uint8 * n)()


def arr(b):
    return (ctypes.c_uint8 * len(b)).from_buffer_copy(b)


def hexs(b):
    return bytes(b).hex()


# --- SM3 已知答案测试（GB/T 32905-2016 标准向量）---
lib.edoc_sm3.argtypes = [u8p, csize, u8p]
lib.edoc_sm3.restype = None
dgst = buf(32)
lib.edoc_sm3(arr(b"abc"), 3, dgst)
expect_abc = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
assert hexs(dgst) == expect_abc, f"SM3(abc)={hexs(dgst)}"
print("SM3(abc)  :", hexs(dgst), "标准向量一致 OK")

# --- SM3-HMAC 可用性 ---
lib.edoc_sm3_hmac.argtypes = [u8p, csize, u8p, csize, u8p]
lib.edoc_sm3_hmac.restype = None
mac = buf(32)
lib.edoc_sm3_hmac(arr(b"k" * 32), 32, arr(b"data"), 4, mac)
print("SM3-HMAC  :", hexs(mac))

# --- SM2 密钥对 ---
lib.edoc_sm2_keygen.argtypes = [u8p, u8p]
lib.edoc_sm2_keygen.restype = ctypes.c_int
priv, pub = buf(32), buf(64)
assert lib.edoc_sm2_keygen(priv, pub) == 0, "keygen failed"
print("SM2 priv  :", hexs(priv))
print("SM2 pub   :", hexs(pub))

# --- SM2 签名 / 验签 ---
msg = b"edoc-smoke-test"
md = buf(32)
lib.edoc_sm3(arr(msg), len(msg), md)

lib.edoc_sm2_sign.argtypes = [u8p, u8p, u8p, szp]
lib.edoc_sm2_sign.restype = ctypes.c_int
sig = buf(72)
siglen = csize(72)
assert lib.edoc_sm2_sign(priv, md, sig, ctypes.byref(siglen)) == 0
print("SM2 sig   :", hexs(sig)[:2 * siglen.value], f"({siglen.value}B, DER)")

lib.edoc_sm2_verify.argtypes = [u8p, u8p, u8p, csize]
lib.edoc_sm2_verify.restype = ctypes.c_int
assert lib.edoc_sm2_verify(pub, md, sig, siglen.value) == 1, "verify failed"
bad = buf(32)
lib.edoc_sm3(arr(b"tampered"), 8, bad)
assert lib.edoc_sm2_verify(pub, bad, sig, siglen.value) == 0, "tamper should fail"
other_priv, other_pub = buf(32), buf(64)
assert lib.edoc_sm2_keygen(other_priv, other_pub) == 0
assert lib.edoc_sm2_verify(other_pub, md, sig, siglen.value) == 0, "wrong key should fail"
print("SM2 验签  : 正确=1, 篡改=0, 换钥=0  OK")

# --- SM2 加解密（用于包裹对称密钥，明文 32B）---
lib.edoc_sm2_encrypt.argtypes = [u8p, u8p, csize, u8p, szp]
lib.edoc_sm2_encrypt.restype = ctypes.c_int
lib.edoc_sm2_decrypt.argtypes = [u8p, u8p, csize, u8p, szp]
lib.edoc_sm2_decrypt.restype = ctypes.c_int

plain = bytes.fromhex("00112233445566778899aabbccddeeff")
ct = buf(512)
ctlen = csize(512)
assert lib.edoc_sm2_encrypt(pub, arr(plain), len(plain), ct, ctypes.byref(ctlen)) == 0
out = buf(512)
outlen = csize(512)
assert lib.edoc_sm2_decrypt(priv, ct, ctlen.value, out, ctypes.byref(outlen)) == 0
assert bytes(out[:outlen.value]) == plain, "sm2 roundtrip mismatch"
print(f"SM2 加解密: {len(plain)}B 明文 -> {ctlen.value}B DER 密文, 往返一致 OK")

# --- SM4-CBC（公文正文加密）---
lib.edoc_sm4_cbc_encrypt.argtypes = [u8p, u8p, u8p, csize, u8p, szp]
lib.edoc_sm4_cbc_encrypt.restype = ctypes.c_int
lib.edoc_sm4_cbc_decrypt.argtypes = [u8p, u8p, u8p, csize, u8p, szp]
lib.edoc_sm4_cbc_decrypt.restype = ctypes.c_int

key = arr(bytes(range(16)))
iv = arr(bytes(range(16, 32)))
body = "某某市人民政府关于调整城市供水价格的通知。正文正文正文。".encode()
enc = buf(len(body) + 32)
enclen = csize(len(body) + 32)
assert lib.edoc_sm4_cbc_encrypt(key, iv, arr(body), len(body), enc, ctypes.byref(enclen)) == 0
dec = buf(len(body) + 32)
declen = csize(len(body) + 32)
assert lib.edoc_sm4_cbc_decrypt(key, iv, enc, enclen.value, dec, ctypes.byref(declen)) == 0
assert bytes(dec[:declen.value]) == body, "sm4 roundtrip mismatch"
print(f"SM4-CBC   : 明文{len(body)}B -> 密文{enclen.value}B, 往返一致 OK")

# --- 随机数 ---
lib.edoc_rand.argtypes = [u8p, csize]
lib.edoc_rand.restype = ctypes.c_int
r1, r2 = buf(16), buf(16)
assert lib.edoc_rand(r1, 16) == 0 and lib.edoc_rand(r2, 16) == 0
assert hexs(r1) != hexs(r2)
print("随机数    :", hexs(r1))
print("\n全部冒烟测试通过")