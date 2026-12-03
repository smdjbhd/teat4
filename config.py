"""全局配置。所有可调参数集中在这里，方便在报告里说明。"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("EDOC_DATA_DIR") or os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "edoc.db")
MASTER_KEY_FILE = os.path.join(DATA_DIR, "master.key.enc")
SECRET_KEY_FILE = os.path.join(DATA_DIR, "session.key")
SHIM_DIR = os.path.join(BASE_DIR, "crypto")
SHIM_PATH = os.path.join(SHIM_DIR, "gmssl_shim.so")

# 口令散列
PWD_SALT_BYTES = 16
PWD_ITERATIONS = 10000          # SM3 迭代次数，报告里说明为何不用单次散列

# 主密钥（MK）保护：口令 + SM3 迭代 KDF 派生 SM4 密钥，包裹 MK 后存 master.key.enc
MK_KDF_ITERATIONS = 20000
MK_PASSPHRASE = os.environ.get("EDOC_MK_PASSPHRASE", "Edoc@Mk2024")

# 会话
SESSION_TIMEOUT_SECONDS = 30 * 60   # 30 分钟空闲超时
SESSION_COOKIE_NAME = "edoc_session"

# 登录失败锁定
LOGIN_MAX_FAIL = 5
LOGIN_LOCK_MINUTES = 10

# 业务常量
SECRET_LEVELS = ["公开", "内部", "秘密", "机密"]
URGENCY_LEVELS = ["普通", "急件", "特急"]
DOC_STATUS_TEXT = {
    "draft": "草稿",
    "pending": "待审核",
    "audited": "已审核",
    "rejected": "已退回",
    "sent": "已发送",
    "archived": "已归档",
}
INBOX_STATUS_TEXT = {
    "pending": "待签收",
    "signed": "已签收",
    "handled": "已处理",
}

# 角色代码（三员分立 + 业务角色）
ROLE_OPERATOR = "operator"      # 操作员（科员）：起草、发送、签收、处理
ROLE_AUDITOR = "auditor"        # 审核员（科长/处长）：审核
ROLE_ADMIN = "admin"            # 系统管理员：账号、组织
ROLE_SECADMIN = "secadmin"      # 安全保密管理员：权限、密钥
ROLE_SECAUDIT = "secaudit"      # 安全审计员：日志

# 三员互斥：同一账号不得同时具备其中两个角色
SEPARATION_ROLES = (ROLE_ADMIN, ROLE_SECADMIN, ROLE_SECAUDIT)


def ensure_dirs():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)