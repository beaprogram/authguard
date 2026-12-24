"""Generate an OpenAPI 3 document from a Spring MVC source tree, for the ZAP API scan (decisions D18).

    python3 openapi_from_source.py <source root> <output.json>

Reads every @RestController / @Controller under the source root: the class-level @RequestMapping
prefix, each @GetMapping / @PostMapping / @PutMapping / @PatchMapping / @DeleteMapping method,
its @PathVariable and @RequestParam parameters and its @RequestBody record type. Request bodies
get a JSON schema and an example built from the record's components (enums from their source).
It stands in for a springdoc spec without adding springdoc to the app. It is a scanner, not a
compiler: it understands the annotation forms used in ordinary Spring code.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MAPPING_RE = re.compile(r"@(Get|Post|Put|Patch|Delete)Mapping\b(\s*\(([^)]*)\))?")
CLASS_MAPPING_RE = re.compile(r"@RequestMapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?\"([^\"]*)\"")
RECORD_RE = re.compile(r"\brecord\s+(\w+)\s*\(")
ENUM_RE = re.compile(r"\benum\s+(\w+)\s*\{([^;}]*)")
SCALARS = {
    "long": ("integer", 1), "Long": ("integer", 1), "int": ("integer", 1), "Integer": ("integer", 1),
    "short": ("integer", 1), "BigDecimal": ("number", 1.00), "double": ("number", 1.0), "Double": ("number", 1.0),
    "boolean": ("boolean", True), "Boolean": ("boolean", True), "String": ("string", "example"),
    "Instant": ("string", "2026-01-01T00:00:00Z"), "LocalDate": ("string", "2026-01-01"),
}


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def balanced(text: str, start: int, open_ch: str = "(", close_ch: str = ")") -> int:
    """Index just after the bracket that closes the one at `start`."""
    depth = 0
    in_string = False
    for i in range(start, len(text)):
        c = text[i]
        if c == '"' and text[i - 1] != "\\":
            in_string = not in_string
        elif not in_string:
            if c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    return i + 1
    return len(text)


def split_top(text: str, sep: str = ",") -> list[str]:
    parts, depth, current, in_string = [], 0, [], False
    for i, c in enumerate(text):
        if c == '"' and (i == 0 or text[i - 1] != "\\"):
            in_string = not in_string
        if not in_string:
            if c in "(<[":
                depth += 1
            elif c in ")>]":
                depth -= 1
            elif c == sep and depth == 0:
                parts.append("".join(current))
                current = []
                continue
        current.append(c)
    if "".join(current).strip():
        parts.append("".join(current))
    return parts


def annotation_value(args: str | None, names: tuple[str, ...] = ("value", "path", "name")) -> str | None:
    if not args:
        return None
    first = re.match(r'\s*"([^"]*)"', args)
    if first:
        return first.group(1)
    for name in names:
        m = re.search(rf'\b{name}\s*=\s*"([^"]*)"', args)
        if m:
            return m.group(1)
    return None


def load_types(root: Path) -> tuple[dict[str, list[tuple[str, str]]], dict[str, list[str]]]:
    records: dict[str, list[tuple[str, str]]] = {}
    enums: dict[str, list[str]] = {}
    for path in root.rglob("*.java"):
        text = strip_comments(path.read_text(encoding="utf-8"))
        for m in RECORD_RE.finditer(text):
            end = balanced(text, m.end() - 1)
            components = []
            for part in split_top(text[m.end():end - 1]):
                part = re.sub(r"@\w+(\s*\((?:[^()]|\([^()]*\))*\))?", " ", part).split()
                if len(part) >= 2:
                    components.append((" ".join(part[:-1]), part[-1]))
            records[m.group(1)] = components
        for m in ENUM_RE.finditer(text):
            enums[m.group(1)] = [v.strip().split("(")[0] for v in m.group(2).split(",") if v.strip()]
    return records, enums


def schema_for(java_type: str, records, enums, depth: int = 0) -> tuple[dict, object]:
    java_type = java_type.replace("final ", "").strip()
    generic = re.match(r"(List|Set|Collection)<(.+)>$", java_type)
    if generic:
        item_schema, item_example = schema_for(generic.group(2), records, enums, depth)
        return {"type": "array", "items": item_schema}, [item_example]
    if java_type in SCALARS:
        kind, example = SCALARS[java_type]
        return {"type": kind}, example
    if java_type in enums:
        return {"type": "string", "enum": enums[java_type]}, enums[java_type][0]
    if java_type in records and depth < 3:
        props, example = {}, {}
        for component_type, name in records[java_type]:
            props[name], example[name] = schema_for(component_type, records, enums, depth + 1)
        return {"type": "object", "properties": props}, example
    return {"type": "string"}, "example"


def operations(root: Path, records, enums) -> dict[str, dict]:
    """Each operation carries `x-authguard-source`: the handler's file (relative to the source root) and line."""
    paths: dict[str, dict] = {}
    for path in sorted(root.rglob("*.java")):
        raw = path.read_text(encoding="utf-8")
        text = strip_comments(raw)
        if "@RestController" not in text and "@Controller" not in text:
            continue
        class_decl = re.search(r"\bclass\s+\w+", text)
        prefix_match = CLASS_MAPPING_RE.search(text[:class_decl.start()]) if class_decl else None
        prefix = prefix_match.group(1) if prefix_match else ""
        for m in MAPPING_RE.finditer(text):
            if class_decl and m.start() < class_decl.start():
                continue
            method = m.group(1).lower()
            sub = annotation_value(m.group(3)) or ""
            # Skip further annotations to the method's parameter list.
            after = m.end()
            while True:
                nxt = re.match(r"\s*@\w+(\s*\()?", text[after:])
                if not nxt:
                    break
                after += nxt.end()
                if nxt.group(1):
                    after = balanced(text, after - 1)
            name_match = re.match(r"[\w<>\[\],.?\s]+?\s+(\w+)\s*\(", text[after:])
            if not name_match:
                continue
            params_start = after + name_match.end() - 1
            params_text = text[params_start + 1:balanced(text, params_start) - 1]
            full = "/" + "/".join(p for p in (prefix.strip("/"), sub.strip("/")) if p)
            parameters, body = [], None
            for param in split_top(params_text):
                tokens = param.strip()
                ann = re.findall(r"@(\w+)(\s*\((?:[^()]|\([^()]*\))*\))?", tokens)
                bare = re.sub(r"@\w+(\s*\((?:[^()]|\([^()]*\))*\))?", " ", tokens).split()
                if len(bare) < 2:
                    continue
                ptype, pname = " ".join(bare[:-1]), bare[-1]
                kinds = {a[0]: a[1] for a in ann}
                if "PathVariable" in kinds:
                    name = annotation_value(kinds["PathVariable"].strip()[1:-1] if kinds["PathVariable"] else None) or pname
                    schema, example = schema_for(ptype, records, enums)
                    parameters.append({"name": name, "in": "path", "required": True, "schema": schema, "example": example})
                elif "RequestParam" in kinds:
                    args = kinds["RequestParam"].strip()[1:-1] if kinds["RequestParam"] else ""
                    name = annotation_value(args) or pname
                    required = "required = false" not in args and "defaultValue" not in args
                    schema, example = schema_for(ptype, records, enums)
                    param_doc = {"name": name, "in": "query", "required": required, "schema": schema, "example": example}
                    if schema.get("type") == "array":
                        param_doc.update(style="form", explode=False)
                    parameters.append(param_doc)
                elif "RequestBody" in kinds:
                    schema, example = schema_for(ptype, records, enums)
                    body = {"required": True, "content": {"application/json": {"schema": schema, "example": example}}}
            op = {"operationId": f"{name_match.group(1)}_{method}_{len(paths)}", "parameters": parameters,
                  "responses": {"default": {"description": "response"}},
                  "x-authguard-source": {"file": path.relative_to(root).as_posix(), "line": text.count("\n", 0, m.start()) + 1}}
            if body:
                op["requestBody"] = body
            paths.setdefault(full, {})[method] = op
    return paths


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    root, out = Path(sys.argv[1]), Path(sys.argv[2])
    records, enums = load_types(root)
    paths = operations(root, records, enums)
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "ledger-api (generated from source for the ZAP API scan)", "version": "bench"},
        "servers": [{"url": "http://localhost:8080"}],
        "paths": dict(sorted(paths.items())),
    }
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    count = sum(len(v) for v in paths.values())
    print(f"openapi: {count} operations on {len(paths)} paths -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
