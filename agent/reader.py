"""
reader.py - Reads an API's OpenAPI spec and turns it into a simple list of endpoints.
"""
import httpx

HTTP_METHODS = ["get", "post", "put", "patch", "delete"]


def fetch_spec(base_url: str) -> dict:
    """Download openapi.json from a running API."""
    response = httpx.get(f"{base_url}/openapi.json", timeout=10)
    response.raise_for_status()
    return response.json()


def resolve_ref(spec: dict, ref: str) -> dict:
    """Follow a reference like '#/components/schemas/ItemIn' to the real schema."""
    node = spec
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def get_body_schema(spec: dict, operation: dict):
    """Return the JSON request body schema of an endpoint, or None."""
    body = operation.get("requestBody")
    if not body:
        return None
    schema = body.get("content", {}).get("application/json", {}).get("schema")
    if not schema:
        return None
    if "$ref" in schema:
        schema = resolve_ref(spec, schema["$ref"])
    return schema


def parse_endpoints(spec: dict) -> list:
    """Turn the raw spec into a clean list of endpoints."""
    endpoints = []
    for path, path_item in spec.get("paths", {}).items():
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not operation:
                continue

            parameters = []
            for param in operation.get("parameters", []):
                parameters.append({
                    "name": param.get("name"),
                    "in": param.get("in"),
                    "required": param.get("required", False),
                })

            needs_auth = any(
                p["name"] and p["name"].lower() == "authorization" for p in parameters
            )

            endpoints.append({
                "method": method.upper(),
                "path": path,
                "summary": operation.get("summary", ""),
                "parameters": parameters,
                "body_schema": get_body_schema(spec, operation),
                "response_codes": list(operation.get("responses", {}).keys()),
                "needs_auth": needs_auth,
            })
    return endpoints


def read_api(base_url: str) -> list:
    """Main function: give it the API address, get back the endpoint list."""
    spec = fetch_spec(base_url)
    return parse_endpoints(spec)