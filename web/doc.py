"""发文管理（M4 里程碑实现）。"""
from flask import Blueprint, render_template

bp = Blueprint("doc", __name__, url_prefix="/doc")


@bp.route("/")
def list_mine():
    return render_template("error.html", code=501, message="发文管理正在实现（M4）")


@bp.route("/<int:did>")
def view_doc(did):
    return render_template("error.html", code=501, message="发文管理正在实现（M4）")