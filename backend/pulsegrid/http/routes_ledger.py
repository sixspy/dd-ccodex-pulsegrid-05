"""遥测册、隔离廊、链路窗。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from pulsegrid.http.deps import get_principal
from pulsegrid.security.hmac_session import Principal

router = APIRouter()


class AdjudicateBody(BaseModel):
    ids: list[int] | None = Field(default=None, max_length=500)


@router.get("/telemetry")
def telemetry(
    request: Request,
    bay: str = "",
    limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(get_principal),
) -> dict:
    del principal
    return {"rows": request.app.state.store.list_telemetry(limit=limit, bay=bay.strip())}


@router.get("/quarantine")
def quarantine(
    request: Request,
    limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(get_principal),
) -> dict:
    del principal
    return {"rows": request.app.state.store.list_quarantine(limit=limit)}


@router.get("/link-board")
def link_board(request: Request, principal: Principal = Depends(get_principal)) -> dict:
    del principal
    store = request.app.state.store
    pending = store.pending_disorder_by_ca()
    rows = []
    for row in store.list_link_board():
        blocked = int(pending.get(int(row["common_addr"]), 0))
        # cut05：停传或存在待裁定乱序片段时，前进灯必须熄灭，杜绝假进度。
        forward_lamp = "亮" if row["phase"] == "传输中" and blocked == 0 else "灭"
        enriched = dict(row)
        enriched["disorder_pending"] = blocked
        enriched["forward_lamp"] = forward_lamp
        rows.append(enriched)
    return {"rows": rows}


@router.post("/quarantine/adjudicate")
def adjudicate(body: AdjudicateBody, request: Request, principal: Principal = Depends(get_principal)) -> dict:
    """裁定乱序隔离行：仅改判状态，乱序样永不晋升遥测册。"""
    del principal
    pipeline = request.app.state.pipeline
    with pipeline.pipeline_lock(), request.app.state.store.transaction():
        changed = request.app.state.store.adjudicate_disorder(body.ids)
    return {"adjudicated": changed, "promoted": 0}
