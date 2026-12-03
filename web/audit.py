"""审计日志查询（安全审计员专用）。"""
from flask import Blueprint, render_template, request

import db
from service import audit_service
from service.auth_service import perm_required

bp = Blueprint("audit", __name__, url_prefix="/audit")


@bp.route("/")
@perm_required("audit:view")
def logs():
    action = (request.args.get("action") or "").strip()
    result = (request.args.get("result") or "").strip()
    keyword = (request.args.get("keyword") or "").strip()
    start = (request.args.get("start") or "").strip()
    end = (request.args.get("end") or "").strip()
    try:
        page = int(request.args.get("page") or 1)
    except ValueError:
        page = 1

    rows, total, page, pages = audit_service.search(
        action=action, result=result, keyword=keyword,
        start=start, end=end, page=page,
    )
    audit_service.log(
        "audit_view", "t_audit_log", None,
        detail="查询条件：动作=%s 结果=%s 关键字=%s 共%d条" % (action or "全部", result or "全部", keyword or "-", total),
    )
    return render_template(
        "audit_logs.html", rows=rows, total=total, page=page, pages=pages,
        stats=audit_service.stats(), actions=audit_service.actions(),
        action=action, result=result, keyword=keyword, start=start, end=end,
        action_text=audit_service.text,
    )


@bp.route("/<int:log_id>")
@perm_required("audit:view")
def detail(log_id):
    row = db.query("SELECT * FROM t_audit_log WHERE id=?", (log_id,), one=True)
    if not row:
        return render_template("error.html", code=404, message="审计记录不存在"), 404
    return render_template("audit_detail.html", row=row, action_text=audit_service.text)