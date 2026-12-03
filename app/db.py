"""Database tables (SQLAlchemy) and the repository the rest of the app uses.

Where this sits in the pipeline: the API creates an analysis row when an
email is uploaded; the background job updates its status and stores the
evidence and report; GET /v1/analyses/{id} reads them back.

Three tables (see docs/database.md for the diagram):
- analyses: one row per upload: id, status, timestamps, error code.
- evidence_rows: the evidence table, one row per finding.
- reports: the judge's final report, one per finished analysis.

PRIVACY: the raw .eml is never stored. Only our own summaries and the
sanitized excerpts (max 200 characters each) reach the database.

Only ``AnalysisRepository`` talks to SQLAlchemy. Swapping SQLite for
PostgreSQL later means changing DATABASE_URL (and adding a driver), not code.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Engine, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy import create_engine, delete, event, func, select, update
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, selectinload, sessionmaker

from app.errors import error_detail
from app.models import FINAL_STATUSES, AnalysisStatus, AnalysisView, EvidenceRow, Reason, Report


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Parent class of all tables."""


class AnalysisRecord(Base):
    """Table ``analyses``: one row per uploaded email."""

    __tablename__ = "analyses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # a UUID
    status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # An error CODE from app/errors.py, never free text (exception text may contain email content).
    error: Mapped[str | None] = mapped_column(String(64))

    evidence_rows: Mapped[list["EvidenceRecord"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", order_by="EvidenceRecord.position")
    report: Mapped["ReportRecord | None"] = relationship(back_populates="analysis", cascade="all, delete-orphan")


class EvidenceRecord(Base):
    """Table ``evidence_rows``: one row of an analysis's evidence table."""

    __tablename__ = "evidence_rows"
    __table_args__ = (UniqueConstraint("analysis_id", "evidence_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"), index=True)
    position: Mapped[int] = mapped_column(Integer)  # keeps E01, E02, ... in order
    evidence_id: Mapped[str] = mapped_column(String(8))  # "E01"
    category: Mapped[str] = mapped_column(String(16))
    check_name: Mapped[str] = mapped_column(String(64))  # "check" is a reserved word in SQL
    result: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[float] = mapped_column(Float)
    summary: Mapped[str] = mapped_column(Text)
    location: Mapped[str] = mapped_column(String(100))
    excerpt: Mapped[str | None] = mapped_column(Text)  # sanitized, <= 200 characters

    analysis: Mapped[AnalysisRecord] = relationship(back_populates="evidence_rows")


class ReportRecord(Base):
    """Table ``reports``: the final report of a finished analysis (one-to-one with analyses)."""

    __tablename__ = "reports"

    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"), primary_key=True)
    verdict: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[str] = mapped_column(String(16))
    summary: Mapped[str] = mapped_column(Text)
    # A list of {"text", "evidence_ids"}. Stored as JSON because it is always
    # read and written together with the report, never queried on its own.
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    recommended_action: Mapped[str] = mapped_column(Text)
    provider: Mapped[str] = mapped_column(String(32))
    model: Mapped[str] = mapped_column(String(100))
    rule_score: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    analysis: Mapped[AnalysisRecord] = relationship(back_populates="report")


# --------------------------------------------------------------------------- #
# Engine setup                                                                #
# --------------------------------------------------------------------------- #


def _configure_sqlite(dbapi_connection: Any, _record: Any) -> None:
    """Per-connection SQLite settings."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")  # SQLite ignores foreign keys unless asked
    cursor.execute("PRAGMA journal_mode=WAL")  # readers (polling GETs) don't block the writing job
    # Deleted analyses (retention) are overwritten with zeros instead of only being
    # marked as free space, so old email excerpts can't be recovered from the file.
    cursor.execute("PRAGMA secure_delete=ON")
    cursor.close()


def create_db_engine(database_url: str) -> Engine:
    """Create the SQLAlchemy engine for DATABASE_URL.

    Example:
        >>> create_db_engine("sqlite:///./test.db").dialect.name
        'sqlite'
    """
    if database_url.startswith("sqlite"):
        # Background jobs run in worker threads, so the connection may be used
        # from a different thread than the one that opened it.
        engine = create_engine(database_url, connect_args={"check_same_thread": False, "timeout": 15})
        event.listen(engine, "connect", _configure_sqlite)
        return engine
    return create_engine(database_url, pool_pre_ping=True)


# Verdict names used by reports saved before 2026-11-28, and what they are now.
# "suspicious" came only from the safety rule, which now answers "phishing".
_OLD_VERDICTS = {"likely_legitimate": "legitimate", "suspicious": "phishing"}


def init_db(engine: Engine) -> None:
    """Create any missing tables and update old verdict names in saved reports.

    Reports only accept "phishing" and "legitimate", so a report saved with an
    old name would fail to load; renaming them at startup keeps old analyses
    readable. Safe to run every time: it changes nothing once updated.
    (A migration tool such as Alembic replaces this in production.)
    """
    Base.metadata.create_all(engine)
    with engine.begin() as connection:
        for old, new in _OLD_VERDICTS.items():
            connection.execute(update(ReportRecord).where(ReportRecord.verdict == old).values(verdict=new))


# --------------------------------------------------------------------------- #
# Repository                                                                  #
# --------------------------------------------------------------------------- #


class AnalysisRepository:
    """All database reads and writes for analyses. Each method is one short transaction.

    Example:
        >>> repo = AnalysisRepository(engine)
        >>> repo.create("3f2c...")
        >>> repo.get("3f2c...").status
        'queued'
    """

    def __init__(self, engine: Engine) -> None:
        self._sessions = sessionmaker(engine, expire_on_commit=False)

    def create(self, analysis_id: str) -> None:
        """Insert a new analysis with status "queued"."""
        with self._sessions.begin() as session:
            session.add(AnalysisRecord(id=analysis_id, status="queued", created_at=_now()))

    def set_status(self, analysis_id: str, status: AnalysisStatus) -> None:
        """Move an analysis to the next pipeline step (parsing, analyzing, judging)."""
        with self._sessions.begin() as session:
            session.execute(update(AnalysisRecord).where(AnalysisRecord.id == analysis_id).values(status=status))

    def save_evidence(self, analysis_id: str, evidence: list[EvidenceRow]) -> None:
        """Store the evidence table (before judging, so it survives a judge failure)."""
        with self._sessions.begin() as session:
            session.add_all(
                EvidenceRecord(
                    analysis_id=analysis_id, position=position, evidence_id=row.id, category=row.category,
                    check_name=row.check, result=row.result, severity=row.severity, confidence=row.confidence,
                    summary=row.summary, location=row.location, excerpt=row.excerpt,
                )
                for position, row in enumerate(evidence)
            )

    def save_report(self, analysis_id: str, report: Report) -> None:
        """Store the final report and mark the analysis "done"."""
        with self._sessions.begin() as session:
            session.add(ReportRecord(
                analysis_id=analysis_id, verdict=report.verdict, confidence=report.confidence,
                summary=report.summary, reasons=[reason.model_dump() for reason in report.reasons],
                recommended_action=report.recommended_action, provider=report.provider, model=report.model,
                rule_score=report.rule_score, created_at=_now(),
            ))
            session.execute(update(AnalysisRecord).where(AnalysisRecord.id == analysis_id)
                            .values(status="done", finished_at=_now(), error=None))

    def mark_failed(self, analysis_id: str, error_code: str) -> None:
        """Mark the analysis "failed" with an error code from app/errors.py."""
        with self._sessions.begin() as session:
            session.execute(update(AnalysisRecord).where(AnalysisRecord.id == analysis_id)
                            .values(status="failed", finished_at=_now(), error=error_code))

    def fail_unfinished(self, error_code: str = "interrupted") -> int:
        """At startup: fail analyses that were still running when the server stopped.

        Their raw email was only in memory, so they can never finish. Returns how many were changed.
        """
        with self._sessions.begin() as session:
            result = session.execute(
                update(AnalysisRecord).where(AnalysisRecord.status.not_in(FINAL_STATUSES))
                .values(status="failed", finished_at=_now(), error=error_code))
            return result.rowcount or 0

    def count_unfinished(self) -> int:
        """How many analyses are queued or still running (used to cap the job queue)."""
        with self._sessions() as session:
            return session.scalar(select(func.count()).select_from(AnalysisRecord)
                                  .where(AnalysisRecord.status.not_in(FINAL_STATUSES))) or 0

    def delete_older_than(self, cutoff: datetime) -> int:
        """Delete analyses created before ``cutoff``, with their evidence and report.

        The evidence and report rows go too, through the tables' ON DELETE CASCADE.

        Args:
            cutoff: A timezone-aware UTC time.

        Returns:
            How many analyses were deleted.
        """
        with self._sessions.begin() as session:
            result = session.execute(delete(AnalysisRecord).where(AnalysisRecord.created_at < cutoff))
            return result.rowcount or 0

    def get(self, analysis_id: str) -> AnalysisView | None:
        """Load an analysis with its evidence and report, shaped for the API. None if unknown."""
        with self._sessions() as session:
            record = session.scalars(
                select(AnalysisRecord).where(AnalysisRecord.id == analysis_id)
                .options(selectinload(AnalysisRecord.evidence_rows), selectinload(AnalysisRecord.report))
            ).one_or_none()
            if record is None:
                return None
            evidence = [
                EvidenceRow(id=row.evidence_id, category=row.category, check=row.check_name,  # type: ignore[arg-type]
                            result=row.result, severity=row.severity, confidence=row.confidence,  # type: ignore[arg-type]
                            summary=row.summary, location=row.location, excerpt=row.excerpt)
                for row in record.evidence_rows
            ]
            report = None
            if record.report is not None:
                r = record.report
                report = Report(verdict=r.verdict, confidence=r.confidence, summary=r.summary,  # type: ignore[arg-type]
                                reasons=[Reason(**reason) for reason in r.reasons],
                                recommended_action=r.recommended_action, provider=r.provider, model=r.model,
                                rule_score=r.rule_score)
            return AnalysisView(
                id=record.id,
                status=record.status,  # type: ignore[arg-type]
                report=report,
                evidence=evidence or None,
                error=error_detail(record.error) if record.status == "failed" and record.error else None,
            )
