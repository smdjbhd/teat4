"""组织单位管理（M2 里程碑实现）。"""
from flask import Blueprint

bp = Blueprint("org", __name__, url_prefix="/org")


@bp.route("/")
def list_org():
    from flask import render_template
    return render_template("error.html", code=501, message="组织管理正在实现（M2）")