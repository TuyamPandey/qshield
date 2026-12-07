from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from qshield.models.cbom import (
    AlgorithmPrimitive,
    CryptoAssetType,
    QuantumReadinessStatus,
)
from qshield.models.findings import (
    AssetScope,
    DetectionConfidence,
    FindingSeverity,
    RawFinding,
)
from qshield.rules.crypto_signatures import (
    CURVE_SYMBOL_RULES,
    HASH_AND_SYMMETRIC_RULES,
    JWT_ALGORITHM_RULES,
    PQC_STRING_IDENTIFIERS,
    STANDALONE_ASYMMETRIC_CALLS,
    CryptoSignatureRule,
    classify_rsa_key_size,
)
from qshield.security.sanitizer import sanitize_snippet

_PY_LANGUAGE = Language(tspython.language())

_LEGACY_TLS_TOKENS: frozenset[str] = frozenset(
    {"PROTOCOL_SSLv23", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1", "TLSv1", "TLSv1_1"}
)


@dataclass
class _AstContext:
    file_path: str
    scope: AssetScope
    source_bytes: bytes
    source_lines: list[str]
    imports: dict[str, str] = field(default_factory=dict)
    constants: dict[str, str | int] = field(default_factory=dict)
    findings: list[RawFinding] = field(default_factory=list)
    seen_keys: set[tuple[str, int]] = field(default_factory=set)

    def text(self, node: Node) -> str:
        raw = self.source_bytes[node.start_byte : node.end_byte]
        return raw.decode("utf-8", errors="replace")

    def line_snippet(self, line_1based: int) -> str:
        if 1 <= line_1based <= len(self.source_lines):
            return sanitize_snippet(self.source_lines[line_1based - 1])
        return ""

    def emit(
        self,
        rule: CryptoSignatureRule,
        node: Node,
        symbol: str,
        key_size: int | None = None,
        confidence: DetectionConfidence = DetectionConfidence.HIGH,
        public_hint: bool = False,
    ) -> None:
        line_no = node.start_point[0] + 1
        dedup_key = (rule.rule_id, line_no)
        if dedup_key in self.seen_keys:
            return
        self.seen_keys.add(dedup_key)

        self.findings.append(
            RawFinding(
                rule_id=rule.rule_id,
                algorithm_name=rule.algorithm_name,
                asset_type=rule.asset_type,
                primitive=rule.primitive,
                oid=rule.oid,
                parameter_set=rule.parameter_set,
                curve=rule.curve,
                mode=rule.mode,
                key_size=key_size,
                classical_security_level=rule.classical_bits,
                nist_quantum_level=rule.nist_quantum_level,
                quantum_status=rule.quantum_status,
                severity=rule.severity,
                confidence=confidence,
                scope=self.scope,
                file_path=self.file_path,
                line_number=line_no,
                symbol=symbol,
                sanitized_snippet=self.line_snippet(line_no),
                is_public_facing_hint=public_hint,
                nist_deprecation_year=rule.nist_deprecation_year,
                remediation_guidance=rule.remediation,
            )
        )


def _strip_quotes(raw: str) -> str:
    stripped = raw.strip()
    for prefix in ("rb", "br", "b", "r", "u", "f"):
        if stripped.lower().startswith(prefix) and len(stripped) > len(prefix):
            rest = stripped[len(prefix) :]
            if rest.startswith(('"""', "'''", '"', "'")):
                stripped = rest
                break
    for q in ('"""', "'''", '"', "'"):
        if stripped.startswith(q) and stripped.endswith(q) and len(stripped) >= 2 * len(q):
            return stripped[len(q) : -len(q)]
    return stripped


def _resolve_qualified_name(node: Node, ctx: _AstContext) -> str:
    if node.type == "identifier":
        name = ctx.text(node)
        if name in ctx.imports:
            return ctx.imports[name]
        const_val = ctx.constants.get(name)
        if isinstance(const_val, str):
            return const_val
        return name
    if node.type == "attribute":
        obj = node.child_by_field_name("object")
        attr = node.child_by_field_name("attribute")
        if obj is not None and attr is not None:
            return f"{_resolve_qualified_name(obj, ctx)}.{ctx.text(attr)}"
    if node.type == "call":
        fn = node.child_by_field_name("function")
        if fn is not None:
            return _resolve_qualified_name(fn, ctx)
    return ctx.text(node)


def _extract_scalar(node: Node, ctx: _AstContext) -> str | int | None:
    if node.type == "integer":
        try:
            return int(ctx.text(node).replace("_", ""), 0)
        except ValueError:
            return None
    if node.type == "string":
        return _strip_quotes(ctx.text(node))
    if node.type == "identifier":
        ident = ctx.text(node)
        if ident in ctx.constants:
            return ctx.constants[ident]
        if ident in ctx.imports:
            return ctx.imports[ident]
    if node.type in {"attribute", "call"}:
        return _resolve_qualified_name(node, ctx)
    return None


def _collect_args(arg_list: Node | None, ctx: _AstContext) -> tuple[list[Node], dict[str, Node]]:
    pos: list[Node] = []
    kw: dict[str, Node] = {}
    if arg_list is None:
        return pos, kw
    for child in arg_list.named_children:
        if child.type == "keyword_argument":
            k_node = child.child_by_field_name("name")
            v_node = child.child_by_field_name("value")
            if k_node is not None and v_node is not None:
                kw[ctx.text(k_node)] = v_node
        elif child.type != "comment":
            pos.append(child)
    return pos, kw


def _extract_strings(node: Node, ctx: _AstContext) -> list[str]:
    scalar = _extract_scalar(node, ctx)
    if isinstance(scalar, str):
        return [scalar]
    if node.type in {"list", "tuple", "set"}:
        out: list[str] = []
        for elem in node.named_children:
            val = _extract_scalar(elem, ctx)
            if isinstance(val, str):
                out.append(val)
        return out
    return []


def _record_import(node: Node, ctx: _AstContext) -> None:
    if node.type == "import_statement":
        for child in node.named_children:
            if child.type == "dotted_name":
                mod = ctx.text(child)
                ctx.imports[mod] = mod
            elif child.type == "aliased_import":
                n_node = child.child_by_field_name("name")
                a_node = child.child_by_field_name("alias")
                if n_node is not None and a_node is not None:
                    ctx.imports[ctx.text(a_node)] = ctx.text(n_node)
    elif node.type == "import_from_statement":
        mod_node = node.child_by_field_name("module_name")
        prefix = ctx.text(mod_node) if mod_node is not None else ""
        for child in node.named_children:
            if mod_node is not None and child.id == mod_node.id:
                continue
            if child.type == "dotted_name":
                sym = ctx.text(child)
                ctx.imports[sym] = f"{prefix}.{sym}" if prefix else sym
            elif child.type == "aliased_import":
                n_node = child.child_by_field_name("name")
                a_node = child.child_by_field_name("alias")
                if n_node is not None and a_node is not None:
                    sym = ctx.text(n_node)
                    ctx.imports[ctx.text(a_node)] = f"{prefix}.{sym}" if prefix else sym


def _record_assignment(node: Node, ctx: _AstContext) -> None:
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is not None and right is not None:
        if left.type == "identifier":
            val = _extract_scalar(right, ctx)
            if val is not None:
                ctx.constants[ctx.text(left)] = val
        elif left.type == "attribute":
            rhs_val = _extract_scalar(right, ctx)
            if isinstance(rhs_val, str):
                tail = rhs_val.split(".")[-1]
                if tail in _LEGACY_TLS_TOKENS:
                    _emit_legacy_tls(right, tail, ctx)


def _emit_legacy_tls(node: Node, token: str, ctx: _AstContext) -> None:
    rule = CryptoSignatureRule(
        rule_id="QS-TLS-LEGACY-PROTOCOL",
        algorithm_name=f"TLS-Legacy-{token}",
        asset_type=CryptoAssetType.PROTOCOL,
        primitive=AlgorithmPrimitive.UNKNOWN,
        quantum_status=QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
        severity=FindingSeverity.CRITICAL,
        nist_deprecation_year=2020,
        remediation="Enforce TLS 1.3 with hybrid X25519MLKEM768 key exchange.",
    )
    ctx.emit(rule, node, symbol=token, public_hint=True)


def _match_curve_or_pqc_token(raw_token: str, node: Node, symbol: str, ctx: _AstContext) -> None:
    parts = [p.strip() for p in raw_token.replace("+", ":").split(":") if p.strip()]
    for part in parts:
        upper_clean = part.upper().replace("_", "-")
        compact = upper_clean.replace("-", "")
        tail = part.split(".")[-1].upper()

        if tail in CURVE_SYMBOL_RULES:
            ctx.emit(CURVE_SYMBOL_RULES[tail], node, symbol=symbol)
            continue

        for pqc_key, pqc_rule in PQC_STRING_IDENTIFIERS.items():
            if upper_clean == pqc_key or compact == pqc_key.replace("-", ""):
                ctx.emit(pqc_rule, node, symbol=symbol)
                break


def _inspect_call(node: Node, ctx: _AstContext) -> None:
    fn_node = node.child_by_field_name("function")
    if fn_node is None:
        return
    qname = _resolve_qualified_name(fn_node, ctx)
    arg_list = node.child_by_field_name("arguments")
    pos_args, kw_args = _collect_args(arg_list, ctx)
    short_tail = qname.split(".")[-1]

    # 1. RSA Key Generation (cryptography.hazmat & PyCryptodome RSA.generate)
    if qname.endswith(("rsa.generate_private_key", "RSA.generate")):
        bits: int | None = None
        if "key_size" in kw_args:
            val = _extract_scalar(kw_args["key_size"], ctx)
            bits = val if isinstance(val, int) else None
        elif "bits" in kw_args:
            val = _extract_scalar(kw_args["bits"], ctx)
            bits = val if isinstance(val, int) else None
        elif qname.endswith("RSA.generate") and len(pos_args) >= 1:
            val = _extract_scalar(pos_args[0], ctx)
            bits = val if isinstance(val, int) else None
        elif len(pos_args) >= 2:
            val = _extract_scalar(pos_args[1], ctx)
            bits = val if isinstance(val, int) else None

        rsa_rule = classify_rsa_key_size(bits)
        ctx.emit(rsa_rule, node, symbol=qname, key_size=bits or 2048)
        return

    # 2. Elliptic Curve Constructors & Key Generation
    if short_tail in CURVE_SYMBOL_RULES:
        ctx.emit(CURVE_SYMBOL_RULES[short_tail], node, symbol=qname)
        return

    if qname.endswith(("ec.generate_private_key", "ec.derive_private_key")):
        curve_node = kw_args.get("curve") or (pos_args[0] if pos_args else None)
        if curve_node is not None:
            resolved = _extract_scalar(curve_node, ctx)
            if isinstance(resolved, str):
                _match_curve_or_pqc_token(resolved, node, qname, ctx)
        return

    # 3. Standalone Asymmetric Calls (X25519, Ed25519, DSA, FFDH)
    for suffix, rule in STANDALONE_ASYMMETRIC_CALLS.items():
        if qname.endswith(suffix):
            ctx.emit(rule, node, symbol=qname)
            return

    # 4. Hash & Authenticated Symmetric Primitives (with FIPS usedforsecurity guard)
    upper_tail = short_tail.upper()
    if upper_tail in HASH_AND_SYMMETRIC_RULES and any(
        m in qname.lower() for m in ("hash", "aesgcm", "chacha20")
    ):
        used_sec = kw_args.get("usedforsecurity")
        if used_sec is not None and ctx.text(used_sec) == "False":
            return
        ctx.emit(HASH_AND_SYMMETRIC_RULES[upper_tail], node, symbol=qname)
        return

    if qname.endswith("hashlib.new") and pos_args:
        used_sec = kw_args.get("usedforsecurity")
        if used_sec is not None and ctx.text(used_sec) == "False":
            return
        algo_str = _extract_scalar(pos_args[0], ctx)
        if isinstance(algo_str, str):
            clean_hash = algo_str.upper().replace("-", "")
            if clean_hash in HASH_AND_SYMMETRIC_RULES:
                ctx.emit(HASH_AND_SYMMETRIC_RULES[clean_hash], node, symbol=qname)
        return

    # 5. JWT Sign / Verify Calls (PyJWT, Authlib, Jose)
    if qname.endswith(("jwt.encode", "jwt.decode")):
        alg_node = kw_args.get("algorithm") or kw_args.get("algorithms")
        if alg_node is not None:
            for alg_name in _extract_strings(alg_node, ctx):
                jwt_rule = JWT_ALGORITHM_RULES.get(alg_name.upper())
                if jwt_rule is not None:
                    ctx.emit(jwt_rule, node, symbol=qname, public_hint=True)
        return

    # 6. SSL/TLS Context & PQC Library Calls (liboqs, OpenSSL groups/curves)
    for arg_node in [*pos_args, *kw_args.values()]:
        for candidate in _extract_strings(arg_node, ctx):
            cand_tail = candidate.split(".")[-1]
            if cand_tail in _LEGACY_TLS_TOKENS:
                _emit_legacy_tls(node, cand_tail, ctx)
            else:
                _match_curve_or_pqc_token(candidate, node, qname, ctx)


def _walk_tree(node: Node, ctx: _AstContext) -> None:
    if node.type in {"import_statement", "import_from_statement"}:
        _record_import(node, ctx)
    elif node.type == "assignment":
        _record_assignment(node, ctx)

    if node.type == "call":
        _inspect_call(node, ctx)

    for child in node.named_children:
        _walk_tree(child, ctx)


def scan_python_source(
    source_bytes: bytes,
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> list[RawFinding]:
    """Parse Python source bytes with Tree-sitter and detect cryptographic usage."""
    parser = Parser(_PY_LANGUAGE)
    tree = parser.parse(source_bytes)
    text_lines = source_bytes.decode("utf-8", errors="replace").splitlines()

    ctx = _AstContext(
        file_path=relative_posix_path,
        scope=scope,
        source_bytes=source_bytes,
        source_lines=text_lines,
    )
    _walk_tree(tree.root_node, ctx)
    return ctx.findings


def scan_python_file(
    file_path: Path,
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> list[RawFinding]:
    return scan_python_source(
        source_bytes=file_path.read_bytes(),
        relative_posix_path=relative_posix_path,
        scope=scope,
    )


