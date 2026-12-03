#!/usr/bin/env python3
"""系统自测脚本：通过 HTTP 走真实业务流程，验证功能与安全要求。

用法：
    python3 scripts/selftest.py [http://127.0.0.1:8000]
退出码 0 表示全部通过。
"""
import http.cookiejar
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + (("  -> " + detail) if detail and not cond else ""))


class Client:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.last_html = ""

    def _open(self, req):
        """返回 (状态码, 文本)；4xx/5xx 也读取响应体，便于断言。"""
        try:
            with self.opener.open(req) as resp:
                self.last_html = resp.read().decode("utf-8", "replace")
                return resp.status, self.last_html
        except urllib.error.HTTPError as e:
            self.last_html = e.read().decode("utf-8", "replace")
            return e.code, self.last_html

    def get(self, path):
        req = urllib.request.Request(BASE + path, method="GET")
        return self._open(req)

    def post(self, path, data):
        body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(BASE + path, data=body, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        return self._open(req)

    def csrf(self):
        m = re.search(r'name="_csrf" value="([^"]+)"', self.last_html)
        return m.group(1) if m else ""

    def login(self, username, password):
        self.get("/login")
        return self.post("/login", {"username": username, "password": password, "_csrf": self.csrf()})


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """保留给需要观察重定向行为的用例。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

    def http_error_302(self, req, fp, code, msg, headers):
        return fp


def section(title):
    print("\n== %s ==" % title)


def main():
    section("M1 登录与会话")
    c = Client()
    status, html = c.get("/")
    check("未登录访问首页被重定向到登录页", "登录" in html or "请使用" in html, "status=%s" % status)

    status, html = c.post("/login", {"username": "zhangwei", "password": "wrong", "_csrf": c.csrf()})
    check("错误口令被拒绝", "不正确" in html, html[:200])

    c2 = Client()
    status, html = c2.login("zhangwei", "Edoc@2024")
    check("正确口令登录成功并进入工作台", "工作台" in html and "张伟" in html, html[:200])

    status, html = c2.get("/")
    check("登录后可访问工作台", "我起草的公文" in html, html[:200])

    status, html = c2.get("/logout")
    status, html = c2.get("/")
    check("退出后回到登录页", "请使用" in html or "登录" in html, html[:200])

    section("M1 CSRF 防护")
    c3 = Client()
    c3.login("zhangwei", "Edoc@2024")
    status, html = c3.post("/login", {"username": "zhangwei", "password": "Edoc@2024", "_csrf": "bad"})
    check("CSRF 令牌错误时拒绝提交", "CSRF" in html or "过期" in html, html[:200])

    print("\n通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败项：" + "；".join(FAIL))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())