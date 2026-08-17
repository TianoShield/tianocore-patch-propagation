"""TreeSitterAnalyzer: identifier-insensitive AST/function-level baseline."""

from __future__ import annotations

import hashlib
from typing import Optional

import tree_sitter
import tree_sitter_c

from tianoshield_propagate.models import (
    ALREADY_PATCHED,
    NOT_APPLICABLE,
    UNCERTAIN,
    VULNERABLE,
    AnalyzerResult,
)

C_LANG = tree_sitter.Language(tree_sitter_c.language())

_PARSER = tree_sitter.Parser(C_LANG)


def parse_c(src: str) -> tree_sitter.Tree:
    return _PARSER.parse(src.encode("utf-8"))


def src_of(node: tree_sitter.Node) -> str:
    return node.text.decode("utf-8", errors="replace")


def walk(node: tree_sitter.Node):
    yield node
    for c in node.children:
        yield from walk(c)


def find_function_node(tree: tree_sitter.Tree, name: str) -> Optional[tree_sitter.Node]:
    """Walk the tree to find a function_definition whose declarator names `name`."""
    def visit(node: tree_sitter.Node) -> Optional[tree_sitter.Node]:
        if node.type == "function_definition":
            decl = node.child_by_field_name("declarator")
            # Drill down to function_declarator -> identifier
            cur = decl
            depth = 0
            while cur is not None and depth < 8:
                if cur.type == "function_declarator":
                    ident = cur.child_by_field_name("declarator")
                    if ident is not None and ident.type == "identifier":
                        if src_of(ident) == name:
                            return node
                cur = cur.child_by_field_name("declarator") if cur.type != "function_declarator" else None
                depth += 1
            # Fallback: search any identifier inside the declarator subtree
            if decl is not None:
                stack = [decl]
                while stack:
                    n = stack.pop()
                    if n.type == "identifier" and src_of(n) == name:
                        return node
                    stack.extend(n.children)
        for child in node.children:
            r = visit(child)
            if r is not None:
                return r
        return None

    return visit(tree.root_node)


def normalize_function(node: tree_sitter.Node) -> str:
    """Return a canonicalized representation of a function:
       - Identifiers belonging to parameters and locals are renamed to var_N
       - All comments are dropped
       - Whitespace is normalized
       - Conditional expressions and operators are preserved as-is

       Globals (functions, types, macros) are preserved by leaving identifiers
       not declared inside this function unchanged.
    """
    local_names: dict[str, str] = {}
    counter = [0]

    def declare(name: str) -> str:
        if name and name not in local_names:
            counter[0] += 1
            local_names[name] = f"var_{counter[0]}"
        return local_names.get(name, name)

    # Helper: given a declarator subtree, find the *innermost* identifier (the variable name).
    # For pointer/array/function declarators this drills past wrapping nodes.
    def innermost_declared_id(decl: tree_sitter.Node) -> Optional[str]:
        cur = decl
        while cur is not None:
            field = cur.child_by_field_name("declarator")
            if field is None:
                break
            cur = field
        if cur is not None and cur.type == "identifier":
            return src_of(cur)
        # Fallback: take the first identifier child anywhere under decl
        for n in walk(decl):
            if n.type == "identifier":
                return src_of(n)
        return None

    # Step 1: collect parameter names from the function's declarator subtree
    fn_decl = node.child_by_field_name("declarator")
    if fn_decl is not None:
        for n in walk(fn_decl):
            if n.type == "parameter_declaration":
                d = n.child_by_field_name("declarator")
                if d is not None:
                    name = innermost_declared_id(d)
                    if name is not None:
                        declare(name)

    body = node.child_by_field_name("body")
    if body is None:
        return ""

    # Step 2: collect local variable names declared inside the body
    for n in walk(body):
        if n.type == "declaration":
            # A declaration may have multiple init_declarators
            for child in n.children:
                if child.type in ("init_declarator", "pointer_declarator", "array_declarator", "identifier"):
                    if child.type == "identifier":
                        # `TYPE name;` — only treat as a local if it's not the type itself
                        # tree-sitter-c marks the type as type_identifier, so a bare identifier
                        # following the type is the variable name.
                        if child.prev_named_sibling is not None:
                            declare(src_of(child))
                    else:
                        name = innermost_declared_id(child)
                        if name is not None:
                            declare(name)

    # Step 3: render the body as a normalized token stream
    tokens: list[str] = []

    def render(n: tree_sitter.Node):
        if n.child_count == 0:
            txt = src_of(n).strip()
            if not txt:
                return
            if n.type == "comment":
                return
            if n.type == "identifier" and txt in local_names:
                tokens.append(local_names[txt])
            else:
                tokens.append(txt)
            return
        for c in n.children:
            render(c)

    render(body)
    return " ".join(tokens)


def ast_hash(src: str, function: str) -> Optional[str]:
    tree = parse_c(src)
    fn = find_function_node(tree, function)
    if fn is None:
        return None
    canon = normalize_function(fn)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]


class TreeSitterAnalyzer:
    name = "tree-sitter"

    def __init__(self, pre_src: str, post_src: str, function: str):
        self.function = function
        self.pre_hash = ast_hash(pre_src, function)
        self.post_hash = ast_hash(post_src, function)

    def analyze(self, vendor_src: str) -> AnalyzerResult:
        h = ast_hash(vendor_src, self.function)
        diagnostics: dict[str, object] = {
            "function_found": h is not None,
            "vendor_hash": h,
            "pre_hash": self.pre_hash,
            "post_hash": self.post_hash,
        }
        if h is None:
            diagnostics["reason_code"] = "FUNCTION_ABSENT_IN_PREPARED_FILE"
            return AnalyzerResult(
                self.name, NOT_APPLICABLE, "high",
                [f"function `{self.function}` not found by tree-sitter in the prepared target file"], diagnostics,
            )
        if h == self.pre_hash:
            diagnostics["reason_code"] = "NORMALIZED_AST_MATCHES_PRE_PATCH"
            return AnalyzerResult(
                self.name, VULNERABLE, "high",
                ["AST-normalized match to upstream pre-patch (identifier-insensitive)"],
                diagnostics,
            )
        if h == self.post_hash:
            diagnostics["reason_code"] = "NORMALIZED_AST_MATCHES_POST_PATCH"
            return AnalyzerResult(
                self.name, ALREADY_PATCHED, "high",
                ["AST-normalized match to upstream post-patch"], diagnostics,
            )
        diagnostics["reason_code"] = "NO_NORMALIZED_AST_MATCH"
        return AnalyzerResult(
            self.name, UNCERTAIN, "low",
            [
                "no AST-level match after identifier normalization",
                f"vendor hash={h} pre={self.pre_hash} post={self.post_hash}",
            ],
            diagnostics,
        )
