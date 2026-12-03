"""收文管理页面：收文列表、查看（解密）、签收、办理。"""
from flask import (Blueprint, abort, flash, redirect, render_template, request,
                   url_for)

from service import doc_service, inbox_service, key_service
from service.auth_service import current_user, perm_required

bp = Blueprint("inbox", __name__, url_prefix="/inbox")


@bp.route("/")
@perm_required("inbox:view")
def list_inbox():
    user = current_user()
    status = request.args.get("status") or ""
    keyword = (request.args.get("q") or "").strip()
    return render_template(
        "inbox_list.html",
        items=inbox_service.list_inbox(user, status, keyword),
        status=status,
        keyword=keyword,
        counts=inbox_service.counts(user),
        status_text=inbox_service.STATUS_TEXT,
        unlocked=key_service.is_unlocked(),
    )


@bp.route("/<int:iid>")
@perm_required("inbox:view")
def view(iid):
    user = current_user()
    try:
        data = inbox_service.open_doc(iid, user)
        inbox_service.mark_read(iid, user)
    except inbox_service.InboxError as e:
        abort(404 if "不存在" in str(e) else 403)
    row = data["row"]
    sign_ok, sign_msg = inbox_service.verify_sign(row) if row["sign_sig_hex"] else (None, "")
    handle_ok, handle_msg = (inbox_service.verify_handle(row) if row["handle_sig_hex"] else (None, ""))
    return render_template(
        "inbox_view.html",
        row=row,
        content=data["content"],
        err=data["err"],
        dek_fp=data.get("dek_fp"),
        sign_ok=sign_ok,
        sign_msg=sign_msg,
        handle_ok=handle_ok,
        handle_msg=handle_msg,
        status_text=inbox_service.STATUS_TEXT,
        flows=doc_service.flows(row["doc_id"]),
    )


@bp.route("/<int:iid>/sign", methods=["POST"])
@perm_required("inbox:sign")
def sign(iid):
    try:
        inbox_service.sign(iid, current_user())
        flash("已签收，签收行为已用 SM2 私钥签名，不可抵赖", "ok")
    except inbox_service.InboxError as e:
        flash(str(e), "error")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("inbox.view", iid=iid))


@bp.route("/<int:iid>/handle", methods=["POST"])
@perm_required("inbox:handle")
def handle(iid):
    try:
        inbox_service.handle(iid, current_user(), request.form.get("opinion") or "")
        flash("办理完成，办理意见已签名存档", "ok")
    except inbox_service.InboxError as e:
        flash(str(e), "error")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("inbox.view", iid=iid))


@bp.route("/print/<int:iid>")
@perm_required("inbox:view")
def print_view(iid):
    """留档打印视图（不记审计，只读）。"""
    try:
        data = inbox_service.open_doc(iid, current_user())
    except inbox_service.InboxError:
        abort(404)
    return render_template("inbox_print.html", row=data["row"], content=data["content"],
                           err=data["err"])