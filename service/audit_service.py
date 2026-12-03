"""审计服务：所有关键操作统一从这里写日志，日志表只允许追加。"""
from flask import has_request_context, request, session

import db

ACTION_TEXT = {
    "login": "登录",
    "login_fail": "登录失败",
    "logout": "退出登录",
    "org_create": "新增组织单位",
    "org_update": "修改组织单位",
    "user_create": "新增用户",
    "user_update": "修改用户",
    "user_reset_pwd": "重置口令",
    "role_perm_update": "调整角色权限",
    "user_role_update": "调整用户角色",
    "key_create": "生成密钥",
    "key_retire": "停用密钥",
    "key_destroy": "销毁密钥",
    "key_unlock": "解锁密钥服务",
    "key_lock": "锁定密钥服务",
    "key_init": "初始化主密钥",
    "key_passwd": "更换主密钥口令",
    "key_rotate": "轮换内容密钥",
    "doc_create": "起草公文",
    "doc_submit": "提交审核",
    "doc_audit": "审核公文",
    "doc_send": "发送公文",
    "doc_view": "查看公文",
    "inbox_sign": "签收公文",
    "inbox_handle": "处理公文",
    "audit_view": "查询审计日志",
    "dict_update": "维护数据字典",
}


def _actor():
    if not has_request_context():
        return None, "system"
    uid = session.get("uid")
    name = session.get("username")
    ip = request.headers.get("X-Forwarded-For") or request.remote_addr
    return uid, f"{name}@{ip}" if name else f"匿名@{ip}"


def log(action, target_type=None, target_id=None, result="success", detail=None):
    """写一条审计记录。任何异常都不允许影响主流程。"""
    uid, who = _actor()
    ip = None
    if has_request_context():
        ip = request.headers.get("X-Forwarded-For") or request.remote_addr
    try:
        db.execute(
            "INSERT INTO t_audit_log"
            " (actor_id, actor_name, actor_ip, action, target_type, target_id, result, detail)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (uid, (session.get("real_name") or session.get("username") or "system")
             if has_request_context() else "system",
             ip, action, target_type, str(target_id) if target_id is not None else None,
             result, detail),
        )
    except Exception:  # noqa: BLE001 - 审计失败不能打断业务
        pass


def text(action):
    return ACTION_TEXT.get(action, action)


def actions():
    """可供筛选的动作列表（动作码 + 中文名）。"""
    return sorted(ACTION_TEXT.items(), key=lambda kv: kv[1])


def search(action=None, result=None, keyword=None, start=None, end=None,
           page=1, page_size=20):
    """按条件查询审计日志，返回 (rows, total, page, pages)。"""
    where, args = [], []
    if action:
        where.append("action = ?")
        args.append(action)
    if result in ("success", "fail"):
        where.append("result = ?")
        args.append(result)
    if keyword:
        where.append("(actor_name LIKE ? OR detail LIKE ? OR target_type LIKE ?"
                     " OR target_id LIKE ? OR action LIKE ?)")
        like = "%" + keyword + "%"
        args.extend([like] * 5)
    if start:
        where.append("created_at >= ?")
        args.append(start)
    if end:
        where.append("created_at <= ?")
        args.append(end + " 23:59:59")
    sql = " FROM t_audit_log"
    if where:
        sql += " WHERE " + " AND ".join(where)
    total = db.query("SELECT COUNT(*) c" + sql, tuple(args), one=True)["c"]
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(max(1, page), pages)
    rows = db.query(
        "SELECT *" + sql + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(args) + (page_size, (page - 1) * page_size),
    )
    return rows, total, page, pages


def stats():
    """审计概览：总数、失败数、涉及的操作员数、最近 24 小时记录数。"""
    row = db.query(
        "SELECT COUNT(*) total,"
        " SUM(CASE WHEN result='fail' THEN 1 ELSE 0 END) fails,"
        " COUNT(DISTINCT actor_name) actors,"
        " SUM(CASE WHEN created_at >= datetime('now','localtime','-1 day')"
        "     THEN 1 ELSE 0 END) recent"
        " FROM t_audit_log",
        one=True,
    )
    return {
        "total": row["total"] or 0,
        "fails": row["fails"] or 0,
        "actors": row["actors"] or 0,
        "recent": row["recent"] or 0,
    }