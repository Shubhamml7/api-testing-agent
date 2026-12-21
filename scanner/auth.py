"""auth.py - Gets login tokens for one or two test users."""
FALLBACK_TOKEN_FIELDS = ["access_token", "token", "jwt", "id_token"]


def _login(sender, cfg: dict, username: str, password: str) -> str:
    payload = {cfg["user_field"]: username, cfg["pass_field"]: password}
    if cfg.get("register_path"):  # optional: create the test user first, errors are ignored
        if cfg["style"] == "form":
            sender.send("POST", cfg["register_path"], data=payload)
        else:
            sender.send("POST", cfg["register_path"], json=payload)

    if cfg["style"] == "form":
        reply = sender.send("POST", cfg["path"], data=payload)
    else:
        reply = sender.send("POST", cfg["path"], json=payload)

    if reply.status == 0:
        raise ValueError(f"Could not reach the login route: {reply.error}")
    if not 200 <= reply.status < 300:
        raise ValueError(f"Login failed for '{username}' with status {reply.status}.")
    data = reply.json()
    if isinstance(data, dict):
        wanted = [cfg.get("token_field")] + FALLBACK_TOKEN_FIELDS
        for key in wanted:
            if key and isinstance(data.get(key), str):
                return data[key]
    raise ValueError(f"Login for '{username}' worked but no token was found in the reply.")


def get_tokens(sender, auth: dict) -> dict:
    """Return {"a": token, "b": token}. Missing users are left out."""
    mode = auth.get("mode", "none")
    if mode == "tokens":
        tokens = {"a": auth.get("token_a", "").strip(), "b": auth.get("token_b", "").strip()}
        return {k: v for k, v in tokens.items() if v}
    if mode == "login":
        tokens = {}
        if auth.get("user_a"):
            tokens["a"] = _login(sender, auth, auth["user_a"], auth.get("pass_a", ""))
        if auth.get("user_b"):
            tokens["b"] = _login(sender, auth, auth["user_b"], auth.get("pass_b", ""))
        return tokens
    return {}