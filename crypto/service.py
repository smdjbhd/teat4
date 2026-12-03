"""GmSSL 3.1.1 的 ctypes 封装。

设计要点：
1. 私钥与对称密钥在本模块之外永远以「被 KEK 加密后的密文」形式存在；
   本模块只提供「明文进、明文出」的运算函数，不负责持久化。
2. 所有错误统一抛 CryptoError，便于业务层区分「密码运算失败」和「程序 bug」。
3. SM2 签名使用 GM/T 0003 推荐的 SM3 摘要 + DER 编码（GmSSL 默认行为）。
"""
import ctypes
import hmac
import os

import config

_lib = None


class CryptoError(Exception):
    pass


def _load_lib():
    global _lib
    if _lib is not None:
        return _lib
    if not os.path.exists(config.SHIM_PATH):
        raise CryptoError(
            "找不到密码动态库 %s，请先在 crypto/ 目录执行 make" % config.SHIM_PATH
        )
    lib = ctypes.CDLL(config.SHIM_PATH)
    u8p = ctypes.POINTER(ctypes.c_ubyte)
    lib.edoc_sm2_keygen.argtypes = [u8p, u8p]
    lib.edoc_sm2_keygen.restype = ctypes.c_int
    lib.edoc_sm2_sign.argtypes = [u8p, u8p, u8p, ctypes.POINTER(ctypes.c_size_t)]
    lib.edoc_sm2_sign.restype = ctypes.c_int
    lib.edoc_sm2_verify.argtypes = [u8p, u8p, u8p, ctypes.c_size_t]
    lib.edoc_sm2_verify.restype = ctypes.c_int
    lib.edoc_sm2_encrypt.argtypes = [
        u8p, u8p, ctypes.c_size_t, u8p, ctypes.POINTER(ctypes.c_size_t)
    ]
    lib.edoc_sm2_encrypt.restype = ctypes.c_int
    lib.edoc_sm2_decrypt.argtypes = [
        u8p, u8p, ctypes.c_size_t, u8p, ctypes.POINTER(ctypes.c_size_t)
    ]
    lib.edoc_sm2_decrypt.restype = ctypes.c_int
    lib.edoc_sm3.argtypes = [u8p, ctypes.c_size_t, u8p]
    lib.edoc_sm3.restype = None
    lib.edoc_sm3_hmac.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t, u8p]
    lib.edoc_sm3_hmac.restype = None
    lib.edoc_sm4_cbc_encrypt.argtypes = [
        u8p, u8p, u8p, ctypes.c_size_t, u8p, ctypes.POINTER(ctypes.c_size_t)
    ]
    lib.edoc_sm4_cbc_encrypt.restype = ctypes.c_int
    lib.edoc_sm4_cbc_decrypt.argtypes = [
        u8p, u8p, u8p, ctypes.c_size_t, u8p, ctypes.POINTER(ctypes.c_size_t)
    ]
    lib.edoc_sm4_cbc_decrypt.restype = ctypes.c_int
    lib.edoc_rand.argtypes = [u8p, ctypes.c_size_t]
    lib.edoc_rand.restype = ctypes.c_int
    _lib = lib
    return lib


def _buf(data):
    """bytes -> (ctypes 数组, 指针)。数组引用需存活到调用结束。"""
    data = data or b"\x00"
    arr = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    return arr, ctypes.cast(arr, ctypes.POINTER(ctypes.c_ubyte))


# ---------------- 随机数 ----------------
def rand_bytes(n):
    buf = (ctypes.c_ubyte * n)()
    # shim 约定：成功返回 0（EDOC_OK），失败返回 -1
    if _load_lib().edoc_rand(buf, n) != 0:
        raise CryptoError("随机数生成失败")
    return bytes(buf)


def new_iv():
    return rand_bytes(16)


# ---------------- 杂凑 ----------------
def sm3(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    out = (ctypes.c_ubyte * 32)()
    arr, ptr = _buf(data)
    _load_lib().edoc_sm3(ptr, len(data), out)
    return bytes(out)


def sm3_hex(data):
    return sm3(data).hex()


def sm3_hmac(key, data):
    out = (ctypes.c_ubyte * 32)()
    karr, kptr = _buf(key)
    darr, dptr = _buf(data)
    _load_lib().edoc_sm3_hmac(kptr, len(key), dptr, len(data), out)
    return bytes(out)


# ---------------- SM2 ----------------
def sm2_keygen():
    """生成 SM2 密钥对，返回 (私钥 32B, 公钥 64B)。"""
    priv = (ctypes.c_ubyte * 32)()
    pub = (ctypes.c_ubyte * 64)()
    if _load_lib().edoc_sm2_keygen(priv, pub) != 0:
        raise CryptoError("SM2 密钥对生成失败")
    return bytes(priv), bytes(pub)


def sm2_sign(priv, digest):
    if len(digest) != 32:
        raise CryptoError("SM2 签名要求 32 字节摘要")
    sig = (ctypes.c_ubyte * 128)()
    siglen = ctypes.c_size_t(128)
    parr, pptr = _buf(priv)
    darr, dptr = _buf(digest)
    if _load_lib().edoc_sm2_sign(pptr, dptr, sig, ctypes.byref(siglen)) != 0:
        raise CryptoError("SM2 签名失败")
    return bytes(sig[: siglen.value])


def sm2_verify(pub, digest, sig):
    if len(digest) != 32 or not sig:
        return False
    karr, kptr = _buf(pub)
    darr, dptr = _buf(digest)
    sarr, sptr = _buf(sig)
    return _load_lib().edoc_sm2_verify(kptr, dptr, sptr, len(sig)) == 1


def sm2_encrypt(pub, data):
    out = (ctypes.c_ubyte * (len(data) + 256))()
    outlen = ctypes.c_size_t(len(out))
    karr, kptr = _buf(pub)
    darr, dptr = _buf(data)
    if _load_lib().edoc_sm2_encrypt(kptr, dptr, len(data), out, ctypes.byref(outlen)) != 0:
        raise CryptoError("SM2 加密失败")
    return bytes(out[: outlen.value])


def sm2_decrypt(priv, cipher):
    out = (ctypes.c_ubyte * (len(cipher) + 256))()
    outlen = ctypes.c_size_t(len(out))
    karr, kptr = _buf(priv)
    carr, cptr = _buf(cipher)
    if _load_lib().edoc_sm2_decrypt(kptr, cptr, len(cipher), out, ctypes.byref(outlen)) != 0:
        raise CryptoError("SM2 解密失败")
    return bytes(out[: outlen.value])


# ---------------- SM4 ----------------
def sm4_encrypt(key, iv, data):
    out = (ctypes.c_ubyte * (len(data) + 16))()
    outlen = ctypes.c_size_t(len(out))
    karr, kptr = _buf(key)
    iarr, iptr = _buf(iv)
    darr, dptr = _buf(data)
    if _load_lib().edoc_sm4_cbc_encrypt(
        kptr, iptr, dptr, len(data), out, ctypes.byref(outlen)
    ) != 0:
        raise CryptoError("SM4 加密失败")
    return bytes(out[: outlen.value])


def sm4_decrypt(key, iv, cipher):
    out = (ctypes.c_ubyte * (len(cipher) + 16))()
    outlen = ctypes.c_size_t(len(out))
    karr, kptr = _buf(key)
    iarr, iptr = _buf(iv)
    carr, cptr = _buf(cipher)
    if _load_lib().edoc_sm4_cbc_decrypt(
        kptr, iptr, cptr, len(cipher), out, ctypes.byref(outlen)
    ) != 0:
        raise CryptoError("SM4 解密失败（密钥或密文被篡改）")
    return bytes(out[: outlen.value])


# ---------------- 口令散列 ----------------
def hash_password(password, salt=None, iterations=None):
    """加盐 + SM3 迭代散列，返回 (salt_hex, hash_hex, iterations)。"""
    iterations = iterations or config.PWD_ITERATIONS
    if salt is None:
        salt = rand_bytes(config.PWD_SALT_BYTES)
    h = sm3(salt + password.encode("utf-8"))
    for _ in range(iterations - 1):
        h = sm3(h + salt)
    return salt.hex(), h.hex(), iterations


def verify_password(password, salt_hex, hash_hex, iterations):
    salt = bytes.fromhex(salt_hex)
    h = sm3(salt + (password or "").encode("utf-8"))
    for _ in range(iterations - 1):
        h = sm3(h + salt)
    return hmac.compare_digest(h.hex(), hash_hex)


def hex_to_bytes(value, expected_len=None):
    try:
        data = bytes.fromhex(value or "")
    except ValueError:
        raise CryptoError("十六进制数据格式错误")
    if expected_len is not None and len(data) != expected_len:
        raise CryptoError("数据长度不正确")
    return data