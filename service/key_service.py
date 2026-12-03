"""密钥服务：三层密钥体系与密钥全生命周期管理。

层次关系：
    MK（主密钥，32B，仅存在于内存）
      └─ 加密保护 KEK（密钥加密密钥，密文存 t_key）
            └─ 加密保护 DEK / 用户 SM2 私钥（密文存 t_key）

持久化约定（对应实验要求「所有私钥、对称密钥不得明文存储」）：
    1. MK 用「口令经 SM3 迭代 KDF 派生的密钥」做 SM4-CBC 加密后存入
       data/master.key.enc，口令本身不落任何存储；
    2. KEK 明文只出现在内存，其密文由 MK 加密后存 t_key；
    3. 用户 SM2 私钥与公文内容密钥（DEK）均用 KEK 加密后存 t_key；
    4. 公钥、密文、IV 以十六进制明文保存，可公开。
"""
import json
import os

import config
import db
from crypto import service as cs
from service import audit_service


class KeyServiceError(Exception):
    """密钥服务业务错误（密钥未解锁、口令错误、密钥不存在等）。"""


_MK = None          # 主密钥明文，仅进程内存


# ---------------- 基础状态 ----------------
def is_unlocked():
    return _MK is not None


def lock():
    global _MK
    _MK = None


def master_exists():
    return os.path.exists(config.MASTER_KEY_FILE)


def _require_unlocked():
    if _MK is None:
        raise KeyServiceError("密码服务未解锁，请先输入主密钥口令")


def _read_blob():
    if not master_exists():
        return None
    with open(config.MASTER_KEY_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_blob(blob):
    tmp = config.MASTER_KEY_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(blob, f)
    os.replace(tmp, config.MASTER_KEY_FILE)


def _kdf(passphrase, salt, iterations):
    """口令 → 16 字节 SM4 密钥：SM3 加盐迭代，抗暴力破解。"""
    h = cs.sm3(salt + (passphrase or "").encode("utf-8"))
    for _ in range(iterations - 1):
        h = cs.sm3(h + salt)
    return h[:16]


def _mk_check(mk, salt):
    """主密钥校验值：口令错误时解出的必然是垃圾，用它排除填充误判。"""
    return cs.sm3(salt + b"|edoc-mk-check|" + mk)[:8].hex()


# ---------------- 主密钥 ----------------
def init_master(passphrase, iterations=None):
    if master_exists():
        raise KeyServiceError("主密钥已存在，不能重复初始化")
    iterations = iterations or config.MK_KDF_ITERATIONS
    salt = cs.rand_bytes(16)
    iv = cs.new_iv()
    mk = cs.rand_bytes(32)
    kek = _kdf(passphrase, salt, iterations)
    _write_blob({
        "salt": salt.hex(),
        "iv": iv.hex(),
        "iter": iterations,
        "cipher": cs.sm4_encrypt(kek, iv, mk).hex(),
        "check": _mk_check(mk, salt),
        "algorithm": "SM4-CBC + SM3-KDF",
    })
    audit_service.log("key_init", "key", "mk", "success", "初始化主密钥")
    return mk


def unlock(passphrase):
    global _MK
    blob = _read_blob()
    if not blob:
        raise KeyServiceError("尚未初始化主密钥")
    salt = bytes.fromhex(blob["salt"])
    try:
        mk = cs.sm4_decrypt(
            _kdf(passphrase, salt, blob["iter"]),
            bytes.fromhex(blob["iv"]),
            bytes.fromhex(blob["cipher"]),
        )
    except cs.CryptoError:
        audit_service.log("key_unlock", "key", "mk", "fail", "主密钥口令错误")
        raise KeyServiceError("主密钥口令错误")
    if len(mk) != 32 or blob.get("check") != _mk_check(mk, salt):
        audit_service.log("key_unlock", "key", "mk", "fail", "主密钥口令错误")
        raise KeyServiceError("主密钥口令错误")
    _MK = mk
    ensure_kek()
    audit_service.log("key_unlock", "key", "mk", "success", "解锁密码服务")
    return True


def change_passphrase(old, new):
    global _MK
    if not new or len(new) < 8:
        raise KeyServiceError("新口令长度不得少于 8 位")
    blob = _read_blob()
    salt = bytes.fromhex(blob["salt"])
    mk = cs.sm4_decrypt(
        _kdf(old, salt, blob["iter"]),
        bytes.fromhex(blob["iv"]),
        bytes.fromhex(blob["cipher"]),
    )
    if len(mk) != 32 or blob.get("check") != _mk_check(mk, salt):
        audit_service.log("key_passwd", "key", "mk", "fail", "原主密钥口令错误")
        raise KeyServiceError("原主密钥口令错误，未做任何修改")
    new_salt = cs.rand_bytes(16)
    new_iv = cs.new_iv()
    _write_blob({
        "salt": new_salt.hex(),
        "iv": new_iv.hex(),
        "iter": blob["iter"],
        "cipher": cs.sm4_encrypt(_kdf(new, new_salt, blob["iter"]), new_iv, mk).hex(),
        "check": _mk_check(mk, new_salt),
        "algorithm": "SM4-CBC + SM3-KDF",
    })
    _MK = mk
    audit_service.log("key_passwd", "key", "mk", "success", "更换主密钥口令")


# ---------------- KEK ----------------
def _unwrap(row):
    """解开 t_key 中保存的密钥明文。

    KEK 由主密钥（MK）保护，其余密钥（内容密钥、用户 SM2 私钥）由 KEK 保护。
    """
    if row["usage"] == "kek" or row["wrap_key_id"] is None:
        wrapping = _MK
    else:
        wrapping = ensure_kek()
    return cs.sm4_decrypt(wrapping, bytes.fromhex(row["iv_hex"]), bytes.fromhex(row["cipher_hex"]))


def ensure_kek():
    _require_unlocked()
    row = db.query("SELECT * FROM t_key WHERE usage='kek' AND state='active'", one=True)
    if row:
        return _unwrap(row)
    plain = cs.rand_bytes(32)
    iv = cs.new_iv()
    db.execute(
        "INSERT INTO t_key (alias,key_type,usage,version,state,cipher_hex,iv_hex)"
        " VALUES ('kek','sm4','kek',1,'active',?,?)",
        (cs.sm4_encrypt(_MK, iv, plain).hex(), iv.hex()),
    )
    audit_service.log("key_create", "key", "kek", "success", "生成密钥加密密钥 KEK")
    return plain


def _store(alias, key_type, usage, plain, public_hex=None,
           owner_user=None, owner_org=None, version=1):
    """用 KEK 加密后入库，返回 t_key.id。"""
    _require_unlocked()
    kek = ensure_kek()
    iv = cs.new_iv()
    cipher = cs.sm4_encrypt(kek, iv, plain)
    kek_row = db.query("SELECT id FROM t_key WHERE usage='kek' AND state='active'", one=True)
    return db.execute(
        "INSERT INTO t_key (alias,key_type,usage,owner_org_id,owner_user_id,version,"
        "state,public_hex,cipher_hex,iv_hex,wrap_key_id)"
        " VALUES (?,?,?,?,?,?,'active',?,?,?,?)",
        (alias, key_type, usage, owner_org, owner_user, version,
         public_hex, cipher.hex(), iv.hex(), kek_row["id"]),
    )


# ---------------- 用户 SM2 密钥对 ----------------
def _user_key_alias(user_id, version):
    return "user-%d-sm2-v%d" % (user_id, version)


def create_user_keypair(user_id, version=1):
    priv, pub = cs.sm2_keygen()
    kid = _store(_user_key_alias(user_id, version), "sm2", "sign", priv,
                 public_hex=pub.hex(), owner_user=user_id, version=version)
    audit_service.log("key_create", "key", kid, "success", "为用户 %d 生成 SM2 签名密钥对" % user_id)
    return kid


def active_user_key(user_id):
    return db.query(
        "SELECT * FROM t_key WHERE owner_user_id=? AND key_type='sm2' AND state='active'"
        " ORDER BY version DESC",
        (user_id,), one=True,
    )


def user_public(user_id):
    row = active_user_key(user_id)
    if not row:
        raise KeyServiceError("用户 %d 尚未生成 SM2 密钥对" % user_id)
    return bytes.fromhex(row["public_hex"])


def sign_as_user(user_id, digest):
    """用用户私钥做 SM2 签名，返回 (签名 bytes, 公钥 hex)。"""
    row = active_user_key(user_id)
    if not row:
        raise KeyServiceError("用户 %d 尚未生成 SM2 密钥对，无法签名" % user_id)
    return cs.sm2_sign(_unwrap(row), digest), row["public_hex"]


def decrypt_as_user(user_id, cipher):
    """用用户私钥做 SM2 解密（数字信封解封）。"""
    row = active_user_key(user_id)
    if not row:
        raise KeyServiceError("用户 %d 尚未生成 SM2 密钥对，无法解密信封" % user_id)
    return cs.sm2_decrypt(_unwrap(row), cipher)


# ---------------- 内容密钥（DEK） ----------------
def active_content_key():
    return db.query(
        "SELECT * FROM t_key WHERE key_type='sm4' AND usage='content' AND state='active'"
        " ORDER BY version DESC", one=True,
    )


def rotate_content_key():
    """轮换公文内容密钥：旧密钥转为 retired（仍可解密历史公文），新密钥 active。"""
    _require_unlocked()
    old = active_content_key()
    version = (old["version"] + 1) if old else 1
    if old:
        db.execute("UPDATE t_key SET state='retired', retired_at=datetime('now','localtime')"
                   " WHERE id=?", (old["id"],))
    plain = cs.rand_bytes(32)
    kid = _store("content-v%d" % version, "sm4", "content", plain, version=version)
    audit_service.log("key_rotate", "key", kid, "success", "轮换公文内容密钥到第 %d 版" % version)
    return kid


def ensure_content_key():
    row = active_content_key()
    if row:
        return row
    rotate_content_key()
    return active_content_key()


def encrypt_content(plaintext):
    """SM4-CBC 加密公文正文，返回 (cipher_hex, iv_hex, key_id, digest_hex)。"""
    row = ensure_content_key()
    dek = _unwrap(row)
    iv = cs.new_iv()
    cipher = cs.sm4_encrypt(dek, iv, plaintext.encode("utf-8"))
    return cipher.hex(), iv.hex(), row["id"], cs.sm3(plaintext.encode("utf-8")).hex()


def decrypt_content(row):
    key = db.query("SELECT * FROM t_key WHERE id=?", (row["key_id"],), one=True)
    if not key:
        raise KeyServiceError("公文引用的内容密钥不存在")
    if key["state"] == "destroyed":
        raise KeyServiceError("公文内容密钥已销毁，无法解密")
    plain = cs.sm4_decrypt(_unwrap(key), bytes.fromhex(row["content_iv"]),
                           bytes.fromhex(row["content_cipher"]))
    if cs.sm3(plain).hex() != row["digest_hex"]:
        raise KeyServiceError("正文摘要校验失败，内容可能被篡改")
    return plain.decode("utf-8")


def content_key_bytes(kid):
    """取出某个内容密钥的明文（仅用于生成数字信封，不返回给前端）。"""
    _require_unlocked()
    row = db.query("SELECT * FROM t_key WHERE id=?", (kid,), one=True)
    if not row or row["state"] == "destroyed":
        raise KeyServiceError("内容密钥不存在或已销毁")
    return _unwrap(row)


# ---------------- 生命周期操作 ----------------
def list_keys():
    return db.query(
        "SELECT k.*, o.name AS org_name, u.real_name AS user_name FROM t_key k"
        " LEFT JOIN t_org o ON o.id=k.owner_org_id"
        " LEFT JOIN t_user u ON u.id=k.owner_user_id"
        " ORDER BY k.id DESC"
    )


def retire_key(kid):
    _require_unlocked()
    row = db.query("SELECT * FROM t_key WHERE id=?", (kid,), one=True)
    if not row:
        raise KeyServiceError("密钥不存在")
    if row["usage"] in ("kek", "master"):
        raise KeyServiceError("KEK 与主密钥不允许手工停用")
    db.execute("UPDATE t_key SET state='retired', retired_at=datetime('now','localtime') WHERE id=?", (kid,))
    audit_service.log("key_retire", "key", kid, "success", "停用密钥 %s" % row["alias"])


def destroy_key(kid):
    """销毁密钥：密文被清空，历史公文将不可解密（符合密码应用要求中的销毁环节）。"""
    _require_unlocked()
    row = db.query("SELECT * FROM t_key WHERE id=?", (kid,), one=True)
    if not row:
        raise KeyServiceError("密钥不存在")
    if row["usage"] in ("kek", "master"):
        raise KeyServiceError("KEK 与主密钥不允许销毁")
    if row["usage"] == "content" and row["state"] == "active":
        raise KeyServiceError("请先轮换内容密钥，再销毁旧版本")
    used = db.query("SELECT COUNT(*) AS c FROM t_doc WHERE key_id=?", (kid,), one=True)["c"]
    if used:
        raise KeyServiceError("该密钥仍被 %d 份公文引用，不能销毁" % used)
    db.execute(
        "UPDATE t_key SET state='destroyed', cipher_hex=NULL, iv_hex=NULL,"
        " destroyed_at=datetime('now','localtime') WHERE id=?", (kid,))
    audit_service.log("key_destroy", "key", kid, "success", "销毁密钥 %s" % row["alias"])


def ensure_user_keys():
    """为所有启用用户补齐 SM2 密钥对（幂等）。"""
    _require_unlocked()
    created = 0
    for u in db.query("SELECT id, username FROM t_user WHERE status=1"):
        if not active_user_key(u["id"]):
            create_user_keypair(u["id"])
            created += 1
    return created