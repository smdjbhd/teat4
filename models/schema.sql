-- 电子公文交换系统 数据库结构
-- 约定：所有时间字段用本地时间字符串；密码学材料一律以十六进制字符串或 Base64 保存
PRAGMA foreign_keys = ON;

-- ============ 组织与用户 ============
CREATE TABLE IF NOT EXISTS t_org (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    code        TEXT    NOT NULL UNIQUE,
    name        TEXT    NOT NULL,
    parent_id   INTEGER REFERENCES t_org(id),
    sort        INTEGER NOT NULL DEFAULT 0,
    status      INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS t_user (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    real_name     TEXT    NOT NULL,
    org_id        INTEGER REFERENCES t_org(id),
    pwd_salt      TEXT    NOT NULL,        -- 16 字节随机盐（hex）
    pwd_hash      TEXT    NOT NULL,        -- SM3 迭代 10000 次后的散列（hex）
    pwd_iter      INTEGER NOT NULL,
    status        INTEGER NOT NULL DEFAULT 1,   -- 1 启用 0 停用
    fail_count    INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT,
    last_login_at TEXT,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS t_role (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    code    TEXT    NOT NULL UNIQUE,
    name    TEXT    NOT NULL,
    remark  TEXT,
    builtin INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS t_perm (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    code   TEXT NOT NULL UNIQUE,
    name   TEXT NOT NULL,
    module TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS t_role_perm (
    role_id INTEGER NOT NULL REFERENCES t_role(id) ON DELETE CASCADE,
    perm_id INTEGER NOT NULL REFERENCES t_perm(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, perm_id)
);

CREATE TABLE IF NOT EXISTS t_user_role (
    user_id INTEGER NOT NULL REFERENCES t_user(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES t_role(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- ============ 密钥管理 ============
-- 密钥分层：MK（主密钥，只存在于内存）-> KEK（库中由 MK 包裹）-> DEK（由 KEK 包裹）
CREATE TABLE IF NOT EXISTS t_key (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    alias        TEXT    NOT NULL UNIQUE,
    key_type     TEXT    NOT NULL,          -- sm2 / sm4
    usage        TEXT    NOT NULL,          -- kek / sign / encrypt / content
    owner_org_id INTEGER REFERENCES t_org(id),
    owner_user_id INTEGER REFERENCES t_user(id),
    version      INTEGER NOT NULL DEFAULT 1,
    state        TEXT    NOT NULL DEFAULT 'active',  -- active / retired / destroyed
    public_hex   TEXT,                      -- SM2 公钥 (X||Y, 64B hex)；SM4 为空
    cipher_hex   TEXT,                      -- 私钥或对称密钥的密文（被 KEK 用 SM4-CBC 加密）
    iv_hex       TEXT,
    wrap_key_id  INTEGER REFERENCES t_key(id),       -- 包裹本密钥的 KEK
    created_at   TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    retired_at   TEXT,
    destroyed_at TEXT
);

-- ============ 公文 ============
CREATE TABLE IF NOT EXISTS t_doc (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_no         TEXT    NOT NULL UNIQUE,
    title          TEXT    NOT NULL,
    secret_level   TEXT    NOT NULL DEFAULT '内部',
    urgency        TEXT    NOT NULL DEFAULT '普通',
    drafter_id     INTEGER NOT NULL REFERENCES t_user(id),
    org_id         INTEGER NOT NULL REFERENCES t_org(id),
    content_cipher TEXT    NOT NULL,        -- SM4-CBC 密文（hex）
    content_iv     TEXT    NOT NULL,
    key_id         INTEGER NOT NULL REFERENCES t_key(id),
    digest_hex     TEXT    NOT NULL,        -- 正文摘要（SM3），供签名与校验
    status         TEXT    NOT NULL DEFAULT 'draft',
    send_dgst_hex  TEXT,                    -- 发送时被签名的摘要
    send_sig_hex   TEXT,                    -- 发送人 SM2 签名
    send_pub_hex   TEXT,                    -- 发送人公钥快照
    sent_at        TEXT,
    created_at     TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    updated_at     TEXT
);

CREATE TABLE IF NOT EXISTS t_doc_review (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id      INTEGER NOT NULL REFERENCES t_doc(id),
    reviewer_id INTEGER NOT NULL REFERENCES t_user(id),
    passed      INTEGER NOT NULL,           -- 1 通过 0 退回
    opinion     TEXT,
    dgst_hex    TEXT NOT NULL,              -- 被签名的摘要："文号+摘要+意见"
    sig_hex     TEXT NOT NULL,              -- SM2 签名
    pub_hex     TEXT NOT NULL,              -- 审核员公钥快照
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS t_doc_flow (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id     INTEGER NOT NULL REFERENCES t_doc(id),
    actor_id   INTEGER NOT NULL REFERENCES t_user(id),
    action     TEXT    NOT NULL,
    detail     TEXT,
    created_at TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
);

-- ============ 收文 ============
CREATE TABLE IF NOT EXISTS t_inbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id      INTEGER NOT NULL REFERENCES t_doc(id),
    receiver_id INTEGER NOT NULL REFERENCES t_user(id),
    org_id      INTEGER NOT NULL REFERENCES t_org(id),
    status      TEXT    NOT NULL DEFAULT 'pending',  -- pending / signed / handled
    env_cipher_hex TEXT,                    -- 数字信封：用接收方 SM2 公钥加密的内容密钥
    env_pub_hex    TEXT,                    -- 发送时接收方公钥快照，供验证信封来源
    signed_at   TEXT,
    handled_at  TEXT,
    opinion     TEXT,                       -- 办理意见
    sign_dgst_hex  TEXT,                    -- 签收签名摘要
    sign_sig_hex   TEXT,                    -- 签收签名（SM2）
    sign_pub_hex   TEXT,
    handle_dgst_hex TEXT,                   -- 办理签名摘要
    handle_sig_hex  TEXT,
    handle_pub_hex  TEXT,
    UNIQUE (doc_id, receiver_id)
);

-- ============ 审计 ============
CREATE TABLE IF NOT EXISTS t_audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    actor_id    INTEGER,
    actor_name  TEXT,
    actor_ip    TEXT,
    action      TEXT    NOT NULL,
    target_type TEXT,
    target_id   TEXT,
    result      TEXT    NOT NULL DEFAULT 'success',
    detail      TEXT
);

-- 审计日志只允许追加：任何更新/删除都直接中止事务
CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON t_audit_log
BEGIN
    SELECT RAISE(ABORT, '审计日志不允许修改');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON t_audit_log
BEGIN
    SELECT RAISE(ABORT, '审计日志不允许删除');
END;

-- ============ 数据字典（选做功能） ============
CREATE TABLE IF NOT EXISTS t_dict (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    dict_type TEXT NOT NULL,
    dict_key  TEXT NOT NULL,
    dict_value TEXT NOT NULL,
    sort    INTEGER NOT NULL DEFAULT 0,
    status  INTEGER NOT NULL DEFAULT 1,
    UNIQUE (dict_type, dict_key)
);

CREATE INDEX IF NOT EXISTS idx_doc_status   ON t_doc(status);
CREATE INDEX IF NOT EXISTS idx_doc_org      ON t_doc(org_id);
CREATE INDEX IF NOT EXISTS idx_inbox_recv   ON t_inbox(receiver_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_time   ON t_audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_actor  ON t_audit_log(actor_id);