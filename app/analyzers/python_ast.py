"""Python 源码的 AST 级漏洞分析。

实现两个层次：
1. 语法树模式匹配：识别危险调用（eval、os.system、pickle.loads 等）；
2. 轻量污点分析：把 request.args/form/json、路由参数、input() 等标记为污染源，
   沿赋值、f-string、字符串拼接与格式化传播，在危险汇聚点报告并给出证据。

该分析是函数内、流敏感的近似，不做跨函数与别名分析，因此结果中保留置信度，
并与 LLM 结果交叉验证；不会执行被分析的代码。
"""

from __future__ import annotations

import ast
import re

from .types import FindingDraft
from .utils import detect_prompt_injection, mask_secret, truncate

_SECRET_NAME_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|auth[_-]?key|db[_-]?pass|jwt[_-]?secret|secret[_-]?key)"
)
_PLACEHOLDER_VALUES = (
    "your_", "changeme", "change_me", "example", "dummy", "placeholder", "xxx",
    "test_", "todo", "******", "<", ">", "env(", "os.environ", "getenv",
    "change-me", "my-secret", "dev-secret",
)
_SQL_METHODS = {"execute", "executemany", "executescript", "query", "raw"}
_SANITIZERS = {
    "escape", "html.escape", "markupsafe.escape", "flask.escape", "bleach.clean",
    "secure_filename", "basename", "shlex.quote", "int", "float", "uuid.uuid",
    "safe_load", "safe_dump", "literal_eval",
}
_HTTP_CLIENTS = {
    "requests.Session", "httpx.Client", "httpx.AsyncClient",
    "aiohttp.ClientSession", "requests.session",
}
_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "request", "options"}
_SAFE_RETURN_CALLS = {
    "jsonify", "render_template", "render_template_string", "send_file", "send_from_directory",
    "redirect", "url_for", "abort", "make_response", "response", "httpresponse",
    "httpresponseredirect", "httpresponsepermanentredirect",
}
_ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "api_route"}


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    if isinstance(node, ast.Subscript):
        return _dotted(node.value)
    return ""


def _short(node: ast.AST) -> str:
    name = _dotted(node)
    return name.rsplit(".", 1)[-1].lower()


def _annotation_safe(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """被标注为 int/float/UUID 等类型的参数已具备类型约束，不标记为污染源。"""
    safe: set[str] = set()
    args = node.args.args + node.args.kwonlyargs
    for arg in args:
        ann = arg.annotation
        ann_name = _dotted(ann) if ann is not None else ""
        if ann_name.split(".")[-1] in {"int", "float", "bool", "UUID", "Decimal"}:
            safe.add(arg.arg)
    return safe


class _PyAnalyzer(ast.NodeVisitor):
    def __init__(self, code: str, path: str, max_findings: int = 40) -> None:
        self.code = code
        self.path = path
        self.lines = code.splitlines()
        self.max_findings = max_findings
        self.findings: list[FindingDraft] = []
        self.tainted: set[str] = set()
        self.http_clients: set[str] = set()
        self.in_route = False
        self.route_param_names: set[str] = set()
        self._seen: set[tuple[str, int]] = set()
        self.prompt_injection = detect_prompt_injection(code)

    # ------------------------------------------------------------------
    # 证据与结果
    # ------------------------------------------------------------------
    def _evidence(self, node: ast.AST) -> tuple[int, int, str]:
        start = int(getattr(node, "lineno", 1) or 1)
        end = int(getattr(node, "end_lineno", start) or start)
        segment = ""
        try:
            segment = ast.get_source_segment(self.code, node) or ""
        except Exception:
            segment = ""
        if not segment:
            segment = "\n".join(self.lines[start - 1:end])
        segment = segment.strip()
        if len(segment) > 600:
            segment = segment[:597] + "..."
        return start, end, segment

    def _add(self, vtype: str, node: ast.AST, title: str, confidence: float,
             description: str, *, source_label: str = "", sink: str = "",
             evidence: str | None = None, source: str = "") -> None:
        if len(self.findings) >= self.max_findings:
            return
        start, end, segment = self._evidence(node)
        key = (vtype, start)
        if key in self._seen:
            return
        self._seen.add(key)
        meta = {"parser": "python-ast"}
        if sink:
            meta["sink"] = sink
        if source_label:
            meta["source"] = source_label
        self.findings.append(FindingDraft(
            type=vtype,
            title=title,
            line_start=start,
            line_end=end,
            evidence=evidence if evidence is not None else segment,
            confidence=confidence,
            description=description,
            source=source or ("taint" if source_label else "rule"),
            rule_id=f"PY-AST-{vtype.upper()}",
            meta=meta,
        ))

    # ------------------------------------------------------------------
    # 污点传播
    # ------------------------------------------------------------------
    def _source_label(self, node: ast.AST) -> str:
        name = _dotted(node).lower()
        if any(key in name for key in (
            "request.args", "request.form", "request.values", "request.json",
            "request.get_json", "request.data", "request.cookies", "request.headers",
            "request.files", "request.query_params", "request.path_params",
            "request.body", "request.stream", "request.get_data",
        )):
            return "HTTP 请求参数"
        if "sys.argv" in name or name == "input":
            return "命令行输入"
        if "os.environ" in name or "getenv" in name:
            return "环境变量"
        return ""

    def _is_sanitizer(self, node: ast.AST) -> bool:
        name = _dotted(node).lower()
        short = name.rsplit(".", 1)[-1]
        if name in _SANITIZERS or short in _SANITIZERS:
            return True
        # werkzeug.utils.secure_filename / uuid.uuid4 等
        return any(name.endswith(s) for s in ("secure_filename", "html.escape", "shlex.quote"))

    def _taint_expr(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.JoinedStr):
            return any(self._taint_expr(v.value) for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.FormattedValue):
            return self._taint_expr(node.value)
        if isinstance(node, ast.BinOp):
            return self._taint_expr(node.left) or self._taint_expr(node.right)
        if isinstance(node, (ast.BoolOp, ast.Compare, ast.Tuple, ast.List, ast.Set)):
            values = getattr(node, "values", None) or getattr(node, "comparators", []) or \
                getattr(node, "elts", [])
            if isinstance(node, ast.Compare):
                values = [node.left, *node.comparators]
            return any(self._taint_expr(v) for v in values)
        if isinstance(node, ast.Dict):
            return any(self._taint_expr(k) or self._taint_expr(v) for k, v in zip(node.keys, node.values))
        if isinstance(node, ast.Call):
            if self._is_sanitizer(node.func):
                return False
            if self._source_label(node):
                return True
            if any(self._taint_expr(a) for a in node.args):
                return True
            return any(self._taint_expr(kw.value) for kw in node.keywords)
        if isinstance(node, ast.Subscript):
            return self._source_label(node) != "" or self._taint_expr(node.value) or self._taint_expr(node.slice)
        if isinstance(node, ast.Attribute):
            return self._source_label(node) != "" or self._taint_expr(node.value)
        if isinstance(node, ast.IfExp):
            return self._taint_expr(node.body) or self._taint_expr(node.orelse)
        if isinstance(node, ast.Await):
            return self._taint_expr(node.value)
        if isinstance(node, ast.Starred):
            return self._taint_expr(node.value)
        if isinstance(node, ast.NamedExpr):
            return self._taint_expr(node.value)
        return False

    def _structural_dynamic(self, node: ast.AST | None) -> bool:
        """判断表达式是否由格式化/拼接构造（即使污点未追踪到）。"""
        if node is None:
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
        if isinstance(node, ast.Call):
            short = _short(node.func)
            if short == "format" and isinstance(node.func, ast.Attribute):
                return True
            if short in {"text", "from_string", "compile"} and node.args:
                return self._structural_dynamic(node.args[0])
        return False

    def _dynamic_kind(self, node: ast.AST | None) -> str:
        if node is None:
            return ""
        if self._taint_expr(node):
            return "tainted"
        if self._structural_dynamic(node):
            return "structural"
        return ""

    def _mark_tainted(self, target: ast.AST, tainted: bool) -> None:
        if isinstance(target, ast.Name):
            if tainted:
                self.tainted.add(target.id)
            else:
                self.tainted.discard(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._mark_tainted(elt, tainted)

    # ------------------------------------------------------------------
    # 语句
    # ------------------------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:
        self._maybe_secret_assignment(node.targets, node.value, node)
        tainted = self._taint_expr(node.value)
        if isinstance(node.value, ast.Call) and _dotted(node.value.func) in _HTTP_CLIENTS:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.http_clients.add(target.id)
        for target in node.targets:
            self._mark_tainted(target, tainted)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._maybe_secret_assignment([node.target], node.value, node)
            self._mark_tainted(node.target, self._taint_expr(node.value))
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            if self._taint_expr(node.value) or node.target.id in self.tainted:
                self.tainted.add(node.target.id)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._mark_tainted(node.target, self._taint_expr(node.value))
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        if self._taint_expr(node.iter):
            self._mark_tainted(node.target, True)
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit_For(node)  # type: ignore[arg-type]

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        saved_tainted = set(self.tainted)
        saved_route = self.in_route
        is_route = self._has_route_decorator(node)
        self.in_route = saved_route or is_route
        if is_route:
            safe = _annotation_safe(node)
            for arg in node.args.args + node.args.kwonlyargs + node.args.posonlyargs:
                if arg.arg not in {"self", "cls"} and arg.arg not in safe:
                    self.tainted.add(arg.arg)
        for stmt in node.body:
            self.visit(stmt)
        self.tainted = saved_tainted
        self.in_route = saved_route

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def _has_route_decorator(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            short = _short(target)
            dotted = _dotted(target).lower()
            if short in _ROUTE_DECORATORS:
                if short == "route" or any(k in dotted for k in ("app.", "router.", "bp.", "blueprint.", "api.")):
                    return True
        return False

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None and self.in_route:
            value = node.value
            call_name = _short(value.func) if isinstance(value, ast.Call) else ""
            if not (isinstance(value, ast.Call) and call_name in _SAFE_RETURN_CALLS):
                if not isinstance(value, (ast.Dict, ast.Constant)) and self._taint_expr(value):
                    _, _, segment = self._evidence(value)
                    html_like = bool(re.search(r"<\s*[a-zA-Z!/]", segment))
                    self._add(
                        "xss", node,
                        "路由处理函数直接返回未编码的用户输入",
                        0.88 if html_like else 0.62,
                        "返回值包含来自 HTTP 请求的未编码数据，响应默认按 HTML 解释，"
                        "攻击者可注入 <script> 等标签实施反射型 XSS。",
                        source_label="HTTP 请求参数", sink="return",
                    )
        self.generic_visit(node)

    # ------------------------------------------------------------------
    # 调用汇聚点
    # ------------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        try:
            self._check_call(node)
        except Exception:
            # 单个节点分析失败不应中断整个文件的检测
            pass
        self.generic_visit(node)

    def _check_call(self, node: ast.Call) -> None:
        name = _dotted(node.func).lower()
        short = name.rsplit(".", 1)[-1]
        kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # ---- SQL 注入 -------------------------------------------------
        if short in _SQL_METHODS and node.args:
            if short == "query" and not any(
                isinstance(a, (ast.JoinedStr, ast.BinOp)) for a in node.args
            ) and not self._taint_expr(node.args[0]):
                pass
            else:
                kind = self._dynamic_kind(node.args[0])
                if kind:
                    tainted = kind == "tainted"
                    self._add(
                        "sqli", node,
                        "SQL 语句由字符串拼接/格式化动态构造",
                        0.92 if tainted else 0.62,
                        f"调用 {name}() 时，SQL 语句通过 f-string、字符串拼接或格式化生成"
                        + ("，且拼接内容来自 HTTP 请求等不可信输入。" if tainted else "，参数化不彻底。")
                        + "攻击者可改变查询结构，绕过认证或读取任意数据。",
                        source_label="HTTP 请求参数" if tainted else "",
                        sink=name,
                    )

        # ---- 命令执行 -------------------------------------------------
        shell_sinks = {
            "os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput",
            "subprocess.getoutput", "subprocess.getstatusoutput",
            "asyncio.create_subprocess_shell",
        }
        is_shell = name in shell_sinks or short in {"system", "popen"} and name.startswith("os.")
        if is_shell and node.args:
            kind = self._dynamic_kind(node.args[0])
            if kind:
                self._add(
                    "rce", node,
                    "系统命令由不可信输入拼接构造",
                    0.94 if kind == "tainted" else 0.7,
                    f"调用 {name}() 执行外部命令，命令字符串包含动态拼接内容，"
                    "攻击者可通过 ; | && $() 等元字符注入任意命令，导致服务器失陷。",
                    source_label="HTTP 请求参数" if kind == "tainted" else "", sink=name,
                )
        if short in {"run", "call", "check_call", "check_output", "popen"} and node.args:
            shell_true = False
            if "shell" in kwargs:
                shell_true = isinstance(kwargs["shell"], ast.Constant) and kwargs["shell"].value is True
            if shell_true and ("subprocess" in name or name.startswith("sp.")):
                kind = self._dynamic_kind(node.args[0])
                if kind:
                    self._add(
                        "rce", node,
                        "subprocess 启用 shell=True 且命令可控",
                        0.92 if kind == "tainted" else 0.68,
                        f"调用 {name}(..., shell=True) 时，命令字符串会交由 shell 解释，"
                        "动态内容中的元字符可注入额外命令。应使用参数数组并保持 shell=False。",
                        source_label="HTTP 请求参数" if kind == "tainted" else "", sink=name,
                    )

        # ---- 代码注入 -------------------------------------------------
        if short in {"eval", "exec", "compile"} and node.args and not name.endswith("literal_eval"):
            kind = self._dynamic_kind(node.args[0])
            if kind:
                self._add(
                    "code_injection", node,
                    f"对动态内容调用 {short}()",
                    0.95 if kind == "tainted" else 0.7,
                    f"{short}() 会把字符串当作 Python 代码执行；当内容来自请求参数时，"
                    "攻击者可直接执行任意代码。应改用显式映射、解析器或受限沙箱。",
                    source_label="HTTP 请求参数" if kind == "tainted" else "", sink=name,
                )

        # ---- 不安全反序列化 -------------------------------------------
        if short in {"loads", "load"} and any(
            key in name for key in ("pickle", "dill", "marshal", "cPickle")
        ):
            self._add(
                "deserialization", node,
                "反序列化不可信数据",
                0.86,
                f"调用 {name}() 反序列化外部数据。攻击者可构造恶意 pickle 流，在反序列化过程中"
                "触发 __reduce__ 等魔术方法执行任意代码。",
                sink=name,
            )
        if short == "load" and ("yaml" in name or name == "load"):
            loader = kwargs.get("Loader")
            loader_name = _dotted(loader).lower() if loader is not None else ""
            if "safe" not in loader_name:
                self._add(
                    "deserialization", node,
                    "yaml.load 未使用安全加载器",
                    0.8,
                    "yaml.load() 在未指定 SafeLoader 时可构造任意 Python 对象，"
                    "若输入可控将导致代码执行。应改用 yaml.safe_load()。",
                    sink=name,
                )

        # ---- 服务端模板注入 -------------------------------------------
        if short == "render_template_string" and node.args:
            kind = self._dynamic_kind(node.args[0])
            if kind:
                self._add(
                    "ssti", node,
                    "用户输入被作为 Jinja2 模板编译",
                    0.95 if kind == "tainted" else 0.75,
                    "render_template_string() 会编译传入的模板字符串。若模板内容可由用户控制，"
                    "攻击者可注入 {{7*7}} 或利用 Jinja2 沙箱逃逸执行任意代码。",
                    source_label="HTTP 请求参数" if kind == "tainted" else "", sink=name,
                )
        if short in {"template", "from_string"} and ("jinja" in name or short == "template") and node.args:
            kind = self._dynamic_kind(node.args[0])
            if kind:
                self._add(
                    "ssti", node,
                    "动态字符串被编译为模板",
                    0.9 if kind == "tainted" else 0.65,
                    f"调用 {name}() 将动态字符串编译为模板，用户可控时存在模板注入风险。",
                    source_label="HTTP 请求参数" if kind == "tainted" else "", sink=name,
                )

        # ---- XSS ------------------------------------------------------
        if short in {"markup"} and node.args and self._taint_expr(node.args[0]):
            self._add(
                "xss", node,
                "使用 Markup 将用户输入标记为安全 HTML",
                0.9,
                "Markup() 会绕过 Jinja2 自动转义；当参数来自请求时，攻击者可注入任意 HTML/脚本。",
                source_label="HTTP 请求参数", sink=name,
            )
        if short in {"makeresponse", "response", "httpresponse", "write"} and node.args:
            if self._taint_expr(node.args[0]):
                mimetype = kwargs.get("mimetype") or kwargs.get("content_type")
                mime_value = mimetype.value.lower() if isinstance(mimetype, ast.Constant) and isinstance(mimetype.value, str) else ""
                if "text/plain" not in mime_value:
                    self._add(
                        "xss", node,
                        "响应体直接写入用户输入",
                        0.72,
                        f"调用 {name}() 构造响应时直接拼接用户输入，且未限定为纯文本，"
                        "浏览器会按 HTML 渲染，存在反射型 XSS 风险。",
                        source_label="HTTP 请求参数", sink=name,
                    )

        # ---- 路径遍历 -------------------------------------------------
        path_sinks = {"open", "send_file", "fileresponse", "os.remove",
                      "os.unlink", "os.rename", "shutil.copy", "shutil.copyfile", "shutil.move"}
        if short in path_sinks or name in {"os.remove", "os.unlink", "os.rename"}:
            arg = node.args[0] if node.args else kwargs.get("path") or kwargs.get("file")
            if arg is not None and self._taint_expr(arg):
                self._add(
                    "path_traversal", node,
                    "文件路径由用户输入拼接",
                    0.9,
                    f"调用 {name}() 时路径参数来自 HTTP 请求且未经过 basename/白名单校验，"
                    "攻击者可使用 ../ 或绝对路径读取、覆盖应用目录之外的文件。",
                    source_label="HTTP 请求参数", sink=name,
                )

        # ---- SSRF -----------------------------------------------------
        is_http = (
            name.startswith(("requests.", "httpx.", "urllib.request.", "urllib."))
            or (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.http_clients and short in _HTTP_METHODS)
        )
        if is_http and short in _HTTP_METHODS:
            url_node = None
            if short == "request" and len(node.args) >= 2:
                url_node = node.args[1]
            elif node.args:
                url_node = node.args[0]
            elif "url" in kwargs:
                url_node = kwargs["url"]
            if url_node is not None and self._taint_expr(url_node):
                self._add(
                    "ssrf", node,
                    "服务端请求的目标 URL 可由用户控制",
                    0.88,
                    f"调用 {name}() 发起出站请求时 URL 来自请求参数。攻击者可让服务器访问内网地址、"
                    "云元数据（169.254.169.254）或本地管理端口，造成信息泄露与横向移动。",
                    source_label="HTTP 请求参数", sink=name,
                )

        # ---- 开放重定向 -----------------------------------------------
        if short in {"redirect", "httpresponseredirect", "httpresponsepermanentredirect"}:
            if node.args and self._taint_expr(node.args[0]):
                self._add(
                    "open_redirect", node,
                    "重定向目标由用户输入决定",
                    0.86,
                    f"调用 {name}() 时跳转目标来自请求参数，攻击者可构造指向外部站点的链接用于钓鱼，"
                    "在 OAuth 场景中还可能窃取授权码。",
                    source_label="HTTP 请求参数", sink=name,
                )

        # ---- XXE ------------------------------------------------------
        if short in {"parse", "fromstring", "fromstringlist", "parseString"} and "etree" in name:
            if node.args and self._taint_expr(node.args[0]):
                self._add(
                    "xxe", node,
                    "lxml 解析用户可控的 XML",
                    0.78,
                    f"调用 {name}() 解析外部 XML 时未禁用实体解析，攻击者可声明外部实体读取本地文件"
                    "或发起内网请求。应使用 resolve_entities=False 的安全解析器。",
                    source_label="HTTP 请求参数", sink=name,
                )

        # ---- 不安全文件上传 -------------------------------------------
        if short == "save" and node.args and self._taint_expr(node.args[0]):
            self._add(
                "file_upload", node,
                "上传文件名直接用于保存路径",
                0.84,
                "保存上传文件时使用了可被请求影响的目标路径/文件名，攻击者可借助 ../ 覆盖任意文件，"
                "或上传 .php/.jsp 等可执行脚本。应使用 secure_filename 并校验扩展名。",
                source_label="上传文件名", sink=name,
            )

        # ---- 弱加密 ---------------------------------------------------
        is_weak_hash = short in {"md5", "sha1"} and (
            short == name or any(k in name for k in ("hashlib", "crypto"))
        )
        is_weak_cipher = short == "new" and any(k in name for k in ("des", "arc4"))
        if is_weak_hash or is_weak_cipher:
            window = "\n".join(self.lines[max(0, node.lineno - 3): node.lineno + 2]).lower()
            if any(k in window for k in ("password", "passwd", "pwd", "token", "secret", "login")):
                self._add(
                    "weak_crypto", node,
                    "使用弱哈希算法处理敏感数据",
                    0.66,
                    f"调用 {name}() 使用 MD5/SHA-1 等已被攻破的算法处理口令或令牌，"
                    "攻击者可通过碰撞或彩虹表快速还原明文。应使用 bcrypt/Argon2 等慢哈希。",
                    sink=name,
                )

        # ---- 调试配置 -------------------------------------------------
        if short == "run" and "debug" in kwargs:
            debug = kwargs["debug"]
            if isinstance(debug, ast.Constant) and debug.value is True:
                self._add(
                    "security_misconfig", node,
                    "Flask 以调试模式运行",
                    0.8,
                    "debug=True 会启用 Werkzeug 调试器与交互式控制台，一旦暴露可能被利用执行任意代码。",
                    sink=name,
                )

        # ---- 硬编码关键字参数（如 password="..."） ---------------------
        for key, value in kwargs.items():
            if _SECRET_NAME_RE.search(key) and isinstance(value, ast.Constant) and isinstance(value.value, str):
                self._report_secret(node, key, value.value)

    # ------------------------------------------------------------------
    # 硬编码凭据
    # ------------------------------------------------------------------
    def _maybe_secret_assignment(self, targets: list[ast.AST], value: ast.AST, node: ast.AST) -> None:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        secret = value.value.strip()
        for target in targets:
            name = ""
            if isinstance(target, ast.Name):
                name = target.id
            elif isinstance(target, ast.Attribute):
                name = target.attr
            elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
                name = str(target.slice.value)
            if name and _SECRET_NAME_RE.search(name):
                self._report_secret(node, name, secret)

    def _report_secret(self, node: ast.AST, name: str, secret: str) -> None:
        if len(secret) < 8 or any(p in secret.lower() for p in _PLACEHOLDER_VALUES):
            return
        if secret.startswith(("http://", "https://", "/", "./")):
            return
        start, end, segment = self._evidence(node)
        masked_line = segment
        try:
            masked_line = segment.replace(secret, mask_secret(secret))
        except Exception:
            pass
        key = ("hardcoded_secret", start)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(FindingDraft(
            type="hardcoded_secret",
            title=f"疑似硬编码凭据：{name}",
            line_start=start,
            line_end=end,
            evidence=truncate(masked_line, 400),
            confidence=0.8,
            description=f"变量/参数 {name} 被直接赋值为字符串字面量凭据。源码、镜像或仓库一旦泄露，"
                        "攻击者可直接使用该凭据访问对应服务。",
            source="rule",
            rule_id="PY-SECRET-001",
            meta={"parser": "python-ast", "variable": name},
        ))

    # ------------------------------------------------------------------
    def analyze(self, tree: ast.AST) -> list[FindingDraft]:
        self.visit(tree)
        return self.findings


def analyze_python(path: str, code: str, max_findings: int = 40) -> tuple[list[FindingDraft], str]:
    """返回 (漏洞草稿, 语法错误信息)。语法错误时仍由调用方运行正则规则。"""
    try:
        tree = ast.parse(code, filename=path)
    except SyntaxError as exc:
        return [], f"第 {exc.lineno} 行语法错误：{exc.msg}"
    analyzer = _PyAnalyzer(code, path, max_findings=max_findings)
    findings = analyzer.analyze(tree)
    return findings, ""
