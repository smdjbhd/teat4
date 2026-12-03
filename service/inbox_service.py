"""收文服务：签收、查看、办理。

正文在发送时用一次性数字信封交给接收人：
  内容密钥 --接收人 SM2 公钥--> env_cipher_hex
接收人打开收文时用自己的 SM2 私钥解开信封取得内容密钥，再用内容密钥解正文。
因此收文查看同样要求密码服务已解锁（私钥受 KEK 保护）。
"""
import db
from crypto import service as cs
from service import audit_service, doc_service, key_service


class InboxError(Exception):
    pass


STATUS_TEXT = {"pending": "待签收", "signed": "已签收", "handled": "已办理"}


def _now():
    return db.query("SELECT datetime('now','localtime') AS t", one=True)["t"]


def _fetch(inbox_id, user):
    row = db.query(
        "SELECT i.*, d.doc_no, d.title, d.secret_level, d.urgency, d.status AS doc_status,"
        " d.digest_hex, d.content_cipher, d.content_iv, d.key_id, d.sent_at,"
        " o.name AS org_name, u.real_name AS drafter"
        " FROM t_inbox i JOIN t_doc d ON d.id = i.doc_id"
        " JOIN t_org o ON o.id = d.org_id JOIN t_user u ON u.id = d.drafter_id"
        " WHERE i.id = ?",
        (inbox_id,),
        one=True,
    )
    if not row or row["receiver_id"] != user["id"]:
        raise InboxError("收文不存在，或不属于当前用户")
    return row


def list_inbox(user, status=None, keyword=None):
    sql = (
        "SELECT i.id, i.status, i.signed_at, i.handled_at, d.doc_no, d.title,"
        " d.secret_level, d.urgency, d.sent_at, o.name AS org_name, u.real_name AS drafter"
        " FROM t_inbox i JOIN t_doc d ON d.id = i.doc_id"
        " JOIN t_org o ON o.id = d.org_id JOIN t_user u ON u.id = d.drafter_id"
        " WHERE i.receiver_id = ?"
    )
    args = [user["id"]]
    if status in STATUS_TEXT:
        sql += " AND i.status = ?"
        args.append(status)
    if keyword:
        sql += " AND (d.doc_no LIKE ? OR d.title LIKE ?)"
        args += ["%%%s%%" % keyword, "%%%s%%" % keyword]
    sql += " ORDER BY i.id DESC"
    rows = db.query(sql, args)
    return rows


def counts(user):
    rows = db.query(
        "SELECT status, COUNT(*) AS c FROM t_inbox WHERE receiver_id = ? GROUP BY status",
        (user["id"],),
    )
    data = {k: 0 for k in STATUS_TEXT}
    for r in rows:
        data[r["status"]] = r["c"]
    data["total"] = sum(data.values())
    return data


def open_doc(inbox_id, user):
    """打开收文：解除数字信封并解密正文。"""
    row = _fetch(inbox_id, user)
    result = {"row": row, "content": None, "err": None}
    if not key_service.is_unlocked():
        result["err"] = "密码服务未解锁，无法解除数字信封"
        return result
    if not row["env_cipher_hex"]:
        result["err"] = "该收文缺少数字信封"
        return result
    try:
        dek = key_service.decrypt_as_user(user["id"], bytes.fromhex(row["env_cipher_hex"]))
        result["content"] = cs.sm4_decrypt(
            dek, bytes.fromhex(row["content_iv"]), bytes.fromhex(row["content_cipher"])
        ).decode("utf-8")
        result["dek_fp"] = cs.sm3(dek).hex()[:16]
    except cs.CryptoError as e:
        result["err"] = "数字信封或正文解密失败：%s" % e
    except key_service.KeyServiceError as e:
        result["err"] = str(e)
    return result


def mark_read(inbox_id, user):
    """查看动作留痕（不改状态，签收另有签名）。"""
    row = _fetch(inbox_id, user)
    audit_service.log("inbox_read", "inbox", inbox_id, "success",
                      "查看收文 %s 的状态为%s" % (row["doc_no"], STATUS_TEXT.get(row["status"], row["status"])))


def sign(inbox_id, user):
    """签收：对「文号|正文摘要|签收」做 SM2 签名，接收人不可抵赖。"""
    row = _fetch(inbox_id, user)
    if row["status"] in ("signed", "handled"):
        raise InboxError("该公文已签收")
    payload = "%s|%s|签收" % (row["doc_no"], row["digest_hex"])
    dgst = cs.sm3(payload.encode("utf-8"))
    sig, pub_hex = key_service.sign_as_user(user["id"], dgst)
    now = _now()
    db.execute(
        "UPDATE t_inbox SET status='signed', signed_at=?, sign_dgst_hex=?,"
        " sign_sig_hex=?, sign_pub_hex=? WHERE id=?",
        (now, dgst.hex(), sig.hex(), pub_hex, inbox_id),
    )
    doc_service._flow(row["doc_id"], user["id"], "sign", "签收公文")
    audit_service.log("inbox_sign", "inbox", inbox_id, "success", "签收 %s" % row["doc_no"])
    return now


def verify_sign(row):
    """验证签收签名，重算摘要，防止库内被改。"""
    if not row["sign_sig_hex"] or not row["sign_dgst_hex"]:
        return False, "无签收签名"
    payload = "%s|%s|签收" % (row["doc_no"], row["digest_hex"])
    dgst = cs.sm3(payload.encode("utf-8"))
    if dgst.hex() != row["sign_dgst_hex"]:
        return False, "摘要不一致，公文可能被篡改"
    try:
        ok = cs.sm2_verify(bytes.fromhex(row["sign_pub_hex"]), dgst, bytes.fromhex(row["sign_sig_hex"]))
    except cs.CryptoError:
        ok = False
    return ok, ("签收签名有效" if ok else "签收签名无效")


def handle(inbox_id, user, opinion):
    """办理：填写办理意见并 SM2 签名。"""
    row = _fetch(inbox_id, user)
    opinion = (opinion or "").strip()
    if not opinion:
        raise InboxError("请填写办理意见")
    if len(opinion) > 500:
        raise InboxError("办理意见不得超过 500 字")
    if row["status"] == "pending":
        raise InboxError("请先签收，再办理")
    payload = "%s|%s|%s" % (row["doc_no"], row["digest_hex"], opinion)
    dgst = cs.sm3(payload.encode("utf-8"))
    sig, pub_hex = key_service.sign_as_user(user["id"], dgst)
    now = _now()
    db.execute(
        "UPDATE t_inbox SET status='handled', handled_at=?, opinion=?, handle_dgst_hex=?,"
        " handle_sig_hex=?, handle_pub_hex=? WHERE id=?",
        (now, opinion, dgst.hex(), sig.hex(), pub_hex, inbox_id),
    )
    doc_service._flow(row["doc_id"], user["id"], "handle", "办理公文：" + opinion)
    audit_service.log("inbox_handle", "inbox", inbox_id, "success", "办理 %s" % row["doc_no"])
    return now


def verify_handle(row):
    if not row["handle_sig_hex"]:
        return False, "无办理签名"
    payload = "%s|%s|%s" % (row["doc_no"], row["digest_hex"], row["opinion"] or "")
    dgst = cs.sm3(payload.encode("utf-8"))
    if dgst.hex() != row["handle_dgst_hex"]:
        return False, "摘要不一致，办理意见可能被篡改"
    try:
        ok = cs.sm2_verify(bytes.fromhex(row["handle_pub_hex"]), dgst,
                           bytes.fromhex(row["handle_sig_hex"]))
    except cs.CryptoError:
        ok = False
    return ok, ("办理签名有效" if ok else "办理签名无效")