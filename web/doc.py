"""发文管理页面：起草、列表、查看、提交、审核、发送。"""
from flask import (Blueprint, abort, flash, redirect, render_template, request,
                   url_for)

import config
from service import audit_service, doc_service, key_service
from service.auth_service import current_user, has_perm, perm_required

bp = Blueprint("doc", __name__, url_prefix="/doc")


@bp.route("/")
@perm_required("doc:create")
def list_mine():
    scope = request.args.get("scope") or "mine"
    status = request.args.get("status") or ""
    if scope == "audit" and not has_perm("doc:audit"):
        scope = "mine"
    return render_template(
        "doc_list.html",
        docs=doc_service.list_docs(current_user(), scope, status),
        scope=scope, status=status,
        can_audit=has_perm("doc:audit"),
        unlocked=key_service.is_unlocked(),
        status_text=config.DOC_STATUS_TEXT,
    )


@bp.route("/create", methods=["GET", "POST"])
@perm_required("doc:create")
def create():
    if request.method == "POST":
        try:
            did = doc_service.create(
                current_user(),
                request.form.get("title") or "",
                request.form.get("content") or "",
                request.form.get("secret_level") or "内部",
                request.form.get("urgency") or "普通",
                request.form.get("doc_no"),
            )
            flash("公文已起草，正文已用 SM4-CBC 加密入库", "ok")
            return redirect(url_for("doc.view", did=did))
        except doc_service.DocError as e:
            flash(str(e), "error")
        except key_service.KeyServiceError as e:
            flash(str(e), "error")
    return render_template(
        "doc_form.html",
        doc=None,
        suggested_no=doc_service.next_doc_no(current_user()["org_id"]),
        unlocked=key_service.is_unlocked(),
    )


@bp.route("/<int:did>")
def view(did):
    doc = doc_service.get(did)
    if not doc:
        abort(404)
    if not doc_service.can_view(current_user(), doc):
        abort(403)
    content, err = "", None
    if key_service.is_unlocked():
        try:
            content = key_service.decrypt_content(doc)
        except key_service.KeyServiceError as e:
            err = str(e)
    else:
        err = "密码服务未解锁，正文以密文形式存放，暂不能解密显示"
    review = doc_service.latest_review(did)
    audit_service.log("doc_view", "doc", did, "success", "查看公文 %s" % doc["doc_no"])
    return render_template(
        "doc_view.html", doc=doc, content=content, err=err,
        review=review,
        review_ok=doc_service.verify_review(review, doc),
        send_ok=doc_service.verify_send(doc),
        flows=doc_service.flows(did),
        is_owner=doc_service.is_owner(current_user(), doc),
        can_audit=has_perm("doc:audit"),
        candidates=doc_service.candidates(current_user()) if doc["status"] == "audited" else [],
        status_text=config.DOC_STATUS_TEXT,
    )


@bp.route("/<int:did>/submit", methods=["POST"])
@perm_required("doc:create")
def submit(did):
    try:
        doc_service.submit(did, current_user())
        flash("已提交审核，等待审核员签名确认", "ok")
    except doc_service.DocError as e:
        flash(str(e), "error")
    return redirect(url_for("doc.view", did=did))


@bp.route("/<int:did>/audit", methods=["POST"])
@perm_required("doc:audit")
def audit(did):
    passed = request.form.get("passed") == "1"
    try:
        doc_service.audit(did, current_user(), passed, request.form.get("opinion") or "")
        flash("审核意见已用 SM2 私钥签名并入库", "ok")
    except doc_service.DocError as e:
        flash(str(e), "error")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("doc.view", did=did))


@bp.route("/<int:did>/send", methods=["POST"])
@perm_required("doc:send")
def send(did):
    try:
        n = doc_service.send(did, current_user(),
                             [int(x) for x in request.form.getlist("receiver_ids") if x.isdigit()])
        flash("已发送给 %d 个接收人，内容密钥已用各自 SM2 公钥封装为数字信封" % n, "ok")
    except doc_service.DocError as e:
        flash(str(e), "error")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("doc.view", did=did))