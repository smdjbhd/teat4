"""审计日志查询（M6 里程碑实现）。"""
from flask import Blueprint, render_template

from service.auth_service import perm_required

bp = Blueprint("audit", __name__, url_prefix="/audit")


@bp.route("/")
@perm_required("audit:view")
def logs():
    return render_template("error.html", code=501, message="审计日志正在实现（M6）")