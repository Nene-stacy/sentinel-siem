from fastapi import Request


def get_client_ip(request: Request) -> str | None:
    """
    The address of whoever is connecting.

    In production SEER sits behind Caddy, which sets X-Forwarded-For to
    the real client address (and discards any value a client sends
    itself). The API port is bound to 127.0.0.1 only, so nobody outside
    the server can reach it directly and forge this header.
    """

    forwarded = request.headers.get("x-forwarded-for", "")

    if forwarded:
        return forwarded.split(",")[0].strip()[:45] or None

    return request.client.host if request.client else None
