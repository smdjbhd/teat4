"""密钥服务：主密钥解锁、KEK 与 DEK 管理（M3 里程碑实现）。"""

_MASTER_KEY = None


def is_unlocked():
    return _MASTER_KEY is not None


def unlock(passphrase):
    raise NotImplementedError("M3 里程碑实现")