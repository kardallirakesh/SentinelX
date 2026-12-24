import datetime
import logging
from fastapi import FastAPI, Request
from fastapi.exceptions import HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.exc import SQLAlchemyError
from app.agents.observability import metrics_endpoint_enabled, render_prometheus_metrics
from app.api.routes import router
from app.config import get_settings
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.ws.agent import router as agent_router
from app.ws.dashboard import router as dashboard_router
import app.db.models

settings = get_settings()
logger = logging.getLogger("sentinelx.startup")
app = FastAPI(title="SentinelX API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["*"],
)
app.include_router(router)
app.include_router(agent_router)
app.include_router(dashboard_router)


@app.get("/metrics")
async def prometheus_metrics():
    if not metrics_endpoint_enabled():
        return JSONResponse(
            status_code=404,
            content={"error": {"code": "metrics_not_enabled", "message": "Set ENABLE_METRICS=true or PROMETHEUS_URL to enable /metrics."}},
        )
    async with SessionLocal() as session:
        body = await render_prometheus_metrics(session)
    return PlainTextResponse(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    detail = exc.detail
    if isinstance(detail, dict) and "error" in detail:
        return JSONResponse(status_code=exc.status_code, content=detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": "http_error", "message": str(detail)}},
    )


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"error": {"code": "internal_error", "message": "Internal server error"}},
    )


@app.on_event("startup")
async def startup():
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        from app.db.session import ensure_additive_indexes
        from app.orchestration.loop import loop_manager
        from app.orchestration.scan import recover_interrupted_scans
        await ensure_additive_indexes()
        await recover_interrupted_scans()
        # Resume only loops explicitly enabled by the operator (Pause 24/7 persists as disabled)
        resumed = await loop_manager.resume_persisted_loops()
        if resumed:
            logger.info("Resumed 24/7 five-agent loop for %d server(s)", len(resumed))
    except (SQLAlchemyError, OSError, ConnectionError) as error:
        logger.error("Database initialization failed: %s", error)


@app.on_event("shutdown")
async def shutdown():
    from app.orchestration.checkpointer import get_checkpointer
    from app.orchestration.loop import loop_manager
    from app.orchestration.task_manager import scan_task_manager
    await loop_manager.shutdown()
    await scan_task_manager.shutdown()
    await get_checkpointer().aclose()
