"""spec.py - Reads any OpenAPI spec and turns it into a clean endpoint list."""
import json

HTTP_METHODS = ["get", "post", "put", "patch", "delete"]
SAMPLES = {"string": "test", "integer": 1, "number": 1.5, "boolean": True, "array": [], "object": {}}


def sample_value(kind: str):
    return SAMPLES.get(kind, "test")


def load_spec(source: str) -> dict:
    if source.startswith("http"):
        import httpx

        response = httpx.get(source, timeout=20)
        response.raise_for_status()
        return response.json()
    with open(source, encoding="utf-8") as f:
        return json.load(f)


def resolve(spec: dict, schema):
    for _ in range(10):
        if isinstance(schema, dict) and "$ref" in schema:
            node = spec
            for part in schema["$ref"].lstrip("#/").split("/"):
                node = node.get(part, {})
            schema = node
        else:
            break
    return schema if isinstance(schema, dict) else {}


def field_type(spec: dict, schema) -> str:
    schema = resolve(spec, schema)
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), None)
    if kind == "string" and schema.get("format") == "binary":
        return "file"
    if kind:
        return kind
    for key in ("anyOf", "oneOf"):
        for option in schema.get(key, []):
            option = resolve(spec, option)
            if option.get("type") not in (None, "null"):
                return field_type(spec, option)
    return "string"


def _parse_body(spec: dict, operation: dict):
    body = operation.get("requestBody")
    if not body:
        return None
    content = body.get("content", {})
    for content_type, style in (
        ("application/json", "json"),
        ("application/x-www-form-urlencoded", "form"),
        ("multipart/form-data", "multipart"),
    ):
        if content_type in content:
            schema = resolve(spec, content[content_type].get("schema", {}))
            required = set(schema.get("required", []))
            fields = {
                name: {"type": field_type(spec, prop), "required": name in required}
                for name, prop in schema.get("properties", {}).items()
            }
            return {"style": style, "fields": fields}
    return None


def parse_endpoints(spec: dict) -> list:
    global_security = bool(spec.get("security"))
    endpoints = []
    for path, item in spec.get("paths", {}).items():
        shared = item.get("parameters", [])
        for method in HTTP_METHODS:
            operation = item.get(method)
            if not operation:
                continue
            params = []
            for raw in shared + operation.get("parameters", []):
                p = resolve(spec, raw)
                params.append({
                    "name": p.get("name", ""),
                    "in": p.get("in", ""),
                    "required": bool(p.get("required", False)),
                    "type": field_type(spec, p.get("schema", {})),
                })
            if "security" in operation:
                needs_auth = bool(operation["security"])
            else:
                needs_auth = global_security
            if any(p["in"] == "header" and p["name"].lower() == "authorization" for p in params):
                needs_auth = True
            endpoints.append({
                "method": method.upper(),
                "path": path,
                "summary": operation.get("summary", ""),
                "needs_auth": needs_auth,
                "params": params,
                "body": _parse_body(spec, operation),
            })
    return endpoints