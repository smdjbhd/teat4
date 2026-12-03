"""审计日志查询（M6 里程碑实现）。"""
from flask import Blueprint, render_template

bp = Blueprint("audit", __name__, url_prefix="/audit")


@bp.route("/")
def logs():
    return render_template("error.html", code=501, message="审计日志正在实现（M6）")