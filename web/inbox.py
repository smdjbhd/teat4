"""收文管理（M5 里程碑实现）。"""
from flask import Blueprint, render_template

bp = Blueprint("inbox", __name__, url_prefix="/inbox")


@bp.route("/")
def list_inbox():
    return render_template("error.html", code=501, message="收文管理正在实现（M5）")


@bp.route("/<int:iid>")
def view_inbox(iid):
    return render_template("error.html", code=501, message="收文管理正在实现（M5）")