"""Async SQLAlchemy engine, session factory, and CRUD helpers for SQLite."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from backend.api.validation import (
    escape_like_pattern,
    sanitize_search_query,
    validate_severity_param,
)
from backend.storage.models import AlertModel, AllowlistRuleModel, Base, TrafficStatModel

DEFAULT_DB_PATH: Path = Path(__file__).resolve().parent.parent / "nids_sentinel.db"

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None
_current_db_url: str | None = None


def get_db_url() -> str:
    """Resolve the active async SQLAlchemy database URL."""
    env_url = os.environ.get("NIDS_DB_URL")
    if env_url:
        return env_url
    return f"sqlite+aiosqlite:///{DEFAULT_DB_PATH.as_posix()}"


def get_engine() -> AsyncEngine:
    """Return the active AsyncEngine, recreating it if NIDS_DB_URL changed."""
    global _engine, _session_factory, _current_db_url
    target_url = get_db_url()
    if _engine is None or _current_db_url != target_url:
        engine_kwargs: dict[str, Any] = {"echo": False, "future": True}
        if target_url.startswith("sqlite") and ":memory:" not in target_url:
            engine_kwargs["poolclass"] = NullPool
        _engine = create_async_engine(target_url, **engine_kwargs)
        _session_factory = async_sessionmaker(_engine, expire_on_commit=False)
        _current_db_url = target_url
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the active async_sessionmaker bound to the current engine."""
    get_engine()
    assert _session_factory is not None
    return _session_factory


async def init_db() -> None:
    """Create database tables and apply lightweight additive migrations."""
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if engine.url.get_backend_name() == "sqlite":
            await conn.execute(text("PRAGMA journal_mode=WAL"))
            await conn.execute(text("PRAGMA busy_timeout=5000"))
            cols = (await conn.execute(text("PRAGMA table_info(alerts)"))).fetchall()
            col_names = {row[1] for row in cols}
            if "alert_status" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN alert_status VARCHAR(24) NOT NULL DEFAULT 'OPEN'")
                )
            if "explanation_reasons" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN explanation_reasons JSON NOT NULL DEFAULT '[]'")
                )
            if "remediation_steps" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN remediation_steps JSON NOT NULL DEFAULT '[]'")
                )
            if "sensor_id" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN sensor_id VARCHAR(64) NOT NULL DEFAULT 'local-sensor'")
                )


async def close_db() -> None:
    """Dispose the active database engine."""
    global _engine, _session_factory, _current_db_url
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None
    _current_db_url = None


async def insert_alerts(alerts: list[dict[str, Any]]) -> None:
    """Persist a batch of alert dictionaries."""
    if not alerts:
        return
    factory = get_session_factory()
    async with factory() as session:
        rows = [AlertModel(**alert) for alert in alerts]
        session.add_all(rows)
        await session.commit()


async def insert_traffic_stat(stat: dict[str, Any]) -> None:
    """Persist a single TrafficStat snapshot."""
    factory = get_session_factory()
    async with factory() as session:
        model_fields = {
            col.name for col in TrafficStatModel.__table__.columns if col.name != "id"
        }
        filtered = {k: v for k, v in stat.items() if k in model_fields}
        session.add(TrafficStatModel(**filtered))
        await session.commit()


def _apply_alert_filters(
    stmt: Any,
    severity: str | None = None,
    search: str | None = None,
    sensor_id: str | None = None,
) -> Any:
    clean_severity = validate_severity_param(severity)
    if clean_severity:
        stmt = stmt.where(AlertModel.severity == clean_severity)
    if sensor_id:
        stmt = stmt.where(AlertModel.sensor_id == sensor_id)
    clean_search = sanitize_search_query(search)
    if clean_search:
        escaped = escape_like_pattern(clean_search)
        term = f"%{escaped}%"
        stmt = stmt.where(
            or_(
                AlertModel.src_ip.ilike(term, escape="\\"),
                AlertModel.dst_ip.ilike(term, escape="\\"),
                AlertModel.attack_family.ilike(term, escape="\\"),
                AlertModel.rule_triggered.ilike(term, escape="\\"),
                AlertModel.service.ilike(term, escape="\\"),
                AlertModel.summary.ilike(term, escape="\\"),
            )
        )
    return stmt


async def query_alerts(
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
    search: str | None = None,
    sensor_id: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Query alerts ordered newest-first with total matching count."""
    factory = get_session_factory()
    async with factory() as session:
        count_stmt = _apply_alert_filters(
            select(func.count()).select_from(AlertModel),
            severity=severity,
            search=search,
            sensor_id=sensor_id,
        )
        total = int((await session.execute(count_stmt)).scalar_one() or 0)

        items_stmt = _apply_alert_filters(
            select(AlertModel),
            severity=severity,
            search=search,
            sensor_id=sensor_id,
        )
        items_stmt = (
            items_stmt.order_by(AlertModel.timestamp.desc())
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        rows = (await session.execute(items_stmt)).scalars().all()
        return [row.to_dict() for row in rows], total


async def get_severity_counts() -> dict[str, int]:
    """Return total alert counts broken down by severity."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "TOTAL": 0}
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(AlertModel.severity, func.count()).group_by(AlertModel.severity)
        rows = (await session.execute(stmt)).all()
        for sev, cnt in rows:
            key = str(sev).upper()
            if key in counts:
                counts[key] = int(cnt)
            counts["TOTAL"] += int(cnt)
    return counts


async def get_alert_summary_stats() -> dict[str, Any]:
    """Hydrate distinct flagged IPs, attack family counts, and confidence sum from SQLite."""
    factory = get_session_factory()
    async with factory() as session:
        ip_stmt = select(AlertModel.src_ip).distinct()
        flagged_ips = {str(row[0]) for row in (await session.execute(ip_stmt)).all() if row[0]}

        fam_stmt = select(AlertModel.attack_family, func.count()).group_by(AlertModel.attack_family)
        family_counts = {
            str(fam): int(cnt) for fam, cnt in (await session.execute(fam_stmt)).all() if fam
        }

        conf_stmt = select(
            func.coalesce(func.sum(AlertModel.ml_confidence), 0.0),
            func.count(AlertModel.ml_confidence),
        ).where(AlertModel.ml_confidence > 0)
        conf_sum, conf_count = (await session.execute(conf_stmt)).one()

        return {
            "flagged_ips": flagged_ips,
            "family_counts": family_counts,
            "confidence_sum": float(conf_sum or 0.0),
            "confidence_count": int(conf_count or 0),
        }


async def clear_alerts() -> int:
    """Delete all alerts from SQLite and return the number of deleted rows."""
    factory = get_session_factory()
    async with factory() as session:
        res = await session.execute(delete(AlertModel))
        await session.commit()
        return int(res.rowcount or 0)


async def query_recent_stats(limit: int = 60) -> list[dict[str, Any]]:
    """Fetch the most recent TrafficStat snapshots in chronological order."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = (
            select(TrafficStatModel)
            .order_by(TrafficStatModel.id.desc())
            .limit(max(1, limit))
        )
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in reversed(rows)]


async def prune_old_records(
    stat_retention_hours: int = 72,
    alert_retention_days: int = 30,
) -> dict[str, int]:
    """Delete expired TrafficStat and Alert rows to bound database growth."""
    deleted_stats = 0
    deleted_alerts = 0
    now = datetime.now(timezone.utc)
    factory = get_session_factory()
    async with factory() as session:
        if stat_retention_hours > 0:
            stat_cutoff = (now - timedelta(hours=stat_retention_hours)).isoformat()
            res_stats = await session.execute(
                delete(TrafficStatModel).where(TrafficStatModel.timestamp < stat_cutoff)
            )
            deleted_stats = int(res_stats.rowcount or 0)
        if alert_retention_days > 0:
            alert_cutoff = (now - timedelta(days=alert_retention_days)).isoformat()
            res_alerts = await session.execute(
                delete(AlertModel).where(AlertModel.timestamp < alert_cutoff)
            )
            deleted_alerts = int(res_alerts.rowcount or 0)
        if deleted_stats or deleted_alerts:
            await session.commit()
    return {"stats_deleted": deleted_stats, "alerts_deleted": deleted_alerts}


async def update_alert_status(alert_id: str, status: str) -> dict[str, Any] | None:
    """Update analyst triage status on a persisted alert."""
    factory = get_session_factory()
    async with factory() as session:
        row = await session.get(AlertModel, alert_id)
        if row is None:
            return None
        row.alert_status = status
        await session.commit()
        await session.refresh(row)
        return row.to_dict()


async def list_allowlist_rules() -> list[dict[str, Any]]:
    """Return all allowlist suppression rules ordered newest-first."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(AllowlistRuleModel).order_by(AllowlistRuleModel.created_at.desc())
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in rows]


async def create_allowlist_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Persist a new allowlist suppression rule."""
    factory = get_session_factory()
    async with factory() as session:
        row = AllowlistRuleModel(**rule)
        session.add(row)
        await session.commit()
        return row.to_dict()


async def delete_allowlist_rule(rule_id: str) -> bool:
    """Delete an allowlist rule by ID, returning True if a row was removed."""
    factory = get_session_factory()
    async with factory() as session:
        res = await session.execute(
            delete(AllowlistRuleModel).where(AllowlistRuleModel.id == rule_id)
        )
        await session.commit()
        return bool(res.rowcount and res.rowcount > 0)
