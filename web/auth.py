"""登录 / 登出 / 首页。"""
from flask import Blueprint, redirect, render_template, request, session, url_for

import config
import db
from service import audit_service, auth_service
from service.auth_service import AuthError

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    reason = request.args.get("reason")
    if request.method == "POST":
        try:
            auth_service.login(
                request.form.get("username"), request.form.get("password"),
                request.remote_addr,
            )
        except AuthError as e:
            return render_template("login.html", error=str(e), reason=reason), 200
        nxt = request.args.get("next") or url_for("auth.index")
        if not nxt.startswith("/"):
            nxt = url_for("auth.index")
        return redirect(nxt)
    return render_template("login.html", reason=reason)


@bp.route("/logout", methods=["POST"])
def logout():
    auth_service.logout()
    return redirect(url_for("auth.login"))


@bp.route("/")
def index():
    user = auth_service.current_user()
    roles = auth_service.roles_of(user["id"])
    stats = {
        "my_draft": db.query(
            "SELECT COUNT(*) c FROM t_doc WHERE drafter_id=?", (user["id"],), one=True
        )["c"],
        "my_pending_audit": db.query(
            "SELECT COUNT(*) c FROM t_doc WHERE status='pending' AND org_id=?",
            (user["org_id"],), one=True
        )["c"],
        "inbox_pending": db.query(
            "SELECT COUNT(*) c FROM t_inbox WHERE receiver_id=? AND status='pending'",
            (user["id"],), one=True
        )["c"],
        "my_sent": db.query(
            "SELECT COUNT(*) c FROM t_doc WHERE drafter_id=? AND status IN ('sent','archived')",
            (user["id"],), one=True
        )["c"],
    }
    recent_inbox = db.query(
        "SELECT i.*, d.title, d.doc_no, d.secret_level FROM t_inbox i"
        " JOIN t_doc d ON d.id = i.doc_id WHERE i.receiver_id=?"
        " ORDER BY i.id DESC LIMIT 5",
        (user["id"],),
    )
    recent_docs = db.query(
        "SELECT * FROM t_doc WHERE drafter_id=? ORDER BY id DESC LIMIT 5", (user["id"],)
    )
    org = db.query("SELECT name FROM t_org WHERE id=?", (user["org_id"],), one=True)
    return render_template(
        "index.html", stats=stats, roles=roles,
        recent_inbox=recent_inbox, recent_docs=recent_docs,
        org_name=(org["name"] if org else "（未分配）"),
    )