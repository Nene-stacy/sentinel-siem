"""
The out-of-band callback endpoint.

When SEER tests for a blind flaw — a server that fetches a URL it should
not, an XML parser that follows an external entity — it hands the target a
one-time URL that points here. If the target's server calls it, that is
proof the flaw is real. This endpoint only records the hit; it is
deliberately public and unauthenticated, because the caller is the
vulnerable server, not a signed-in user. It reveals nothing: an unknown
token is answered exactly like a known one.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.core.tenant import get_db
from app.services.vulnerability import oob as oob_service

router = APIRouter(tags=["oob"])

# A 1x1 transparent GIF, so a callback placed in an <img> or a fetch still
# gets a clean, tiny, harmless answer.
_PIXEL = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c"
    "00000000010001000002024401003b"
)


@router.api_route("/oob/{token}", methods=["GET", "POST", "PUT", "HEAD"])
def callback(token: str, request: Request, db: Session = Depends(get_db)) -> Response:
    client = request.client.host if request.client else None
    detail = f"{request.method} {request.headers.get('user-agent', '')[:120]}"

    try:
        oob_service.record_hit(db, token[:64], client, detail)
    except Exception:
        # A callback must never error back to the caller — that would be a
        # signal in itself.
        pass

    return Response(content=_PIXEL, media_type="image/gif")
