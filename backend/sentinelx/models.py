from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator, model_validator
from sqlalchemy import JSON, Integer, String, Text, ForeignKey, LargeBinary, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class EventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1"] = "1"
    event_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    timestamp: datetime
    source: str = Field(min_length=1, max_length=80)
    event_type: Literal["authentication", "process", "network", "dns", "identity"] = "authentication"
    user: str | None = Field(default=None, min_length=1, max_length=128)
    source_ip: IPvAnyAddress | None = None
    source_host: str | None = Field(default=None,min_length=1,max_length=128,pattern=r'^[A-Za-z0-9_.-]+$')
    asset_id: str = Field(min_length=1, max_length=128)
    action: Literal["login_failed", "login_success", "process_start", "connection", "dns_query", "privilege_granted"]
    session_id: str | None = Field(default=None, max_length=128)
    process_name: str | None = Field(default=None, max_length=260)
    command_line: str | None = Field(default=None, max_length=8192)
    destination_ip: IPvAnyAddress | None = None
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    bytes_out: int | None = Field(default=None, ge=0, le=10**15)
    domain: str | None = Field(default=None, max_length=253, pattern=r"^[A-Za-z0-9_.-]+$")
    metadata: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def coherent(self):
        required = {"login_failed": ("authentication", []), "login_success": ("authentication", []),
                    "process_start": ("process", ["process_name", "command_line"]),
                    "connection": ("network", ["destination_ip", "destination_port", "bytes_out"]),
                    "dns_query": ("dns", ["domain"]), "privilege_granted": ("identity", [])}
        kind, fields = required[self.action]
        if self.event_type != kind or any(getattr(self, key) is None for key in fields):
            raise ValueError("Event type/action or required telemetry fields do not match")
        if kind == 'authentication' and (self.user is None or (self.source_ip is None and self.source_host in {None,'-','.'})):
            raise ValueError('Authentication requires an observed user and source IP or workstation')
        if kind in {'network','dns'} and self.source_ip is None:
            raise ValueError('Network and DNS telemetry require an observed source IP')
        return self

    @field_validator("timestamp")
    @classmethod
    def utc(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timezone is required")
        return value.astimezone(timezone.utc)


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: Literal["SX-AUTH-001"] = "SX-AUTH-001"
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    threshold: int = Field(ge=2, le=100)
    window_seconds: int = Field(ge=10, le=3600)


class Base(DeclarativeBase):
    pass


class SchemaVersion(Base):
    __tablename__ = "schema_version"
    id: Mapped[int] = mapped_column(primary_key=True)
    version: Mapped[int]


class Head(Base):
    __tablename__ = "ledger_head"
    id: Mapped[int] = mapped_column(primary_key=True)
    sequence: Mapped[int] = mapped_column(default=0)
    digest: Mapped[str] = mapped_column(String(64), default="0" * 64)


class Audit(Base):
    __tablename__ = "audit"
    sequence: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    payload: Mapped[dict] = mapped_column(JSON)
    previous: Mapped[str] = mapped_column(String(64))
    digest: Mapped[str] = mapped_column(String(64))


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_key: Mapped[str] = mapped_column(String(300), unique=True)
    namespace: Mapped[str] = mapped_column(String(100), index=True)
    timestamp: Mapped[str] = mapped_column(String(40), index=True)
    user: Mapped[str] = mapped_column(String(128), index=True)
    asset: Mapped[str] = mapped_column(String(128), index=True)
    raw_b64: Mapped[str] = mapped_column(Text)
    envelope: Mapped[dict] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(64))
    audit_sequence: Mapped[int] = mapped_column(ForeignKey("audit.sequence"))


class RuleVersion(Base):
    __tablename__ = "rule_versions"
    version: Mapped[str] = mapped_column(String(32), primary_key=True)
    config: Mapped[dict] = mapped_column(JSON)
    report: Mapped[dict] = mapped_column(JSON)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    namespace: Mapped[str] = mapped_column(String(100), index=True)
    assessment: Mapped[dict] = mapped_column(JSON)


class Run(Base):
    __tablename__ = "simulation_runs"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    report: Mapped[dict] = mapped_column(JSON)


class Feedback(Base):
    __tablename__ = "feedback"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"))
    payload: Mapped[dict] = mapped_column(JSON)


class Artifact(Base):
    __tablename__ = "artifacts"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    payload: Mapped[dict] = mapped_column(JSON)


class DatasetFile(Base):
    __tablename__ = 'dataset_files'
    id: Mapped[str] = mapped_column(String(64),primary_key=True)
    dataset_id: Mapped[str] = mapped_column(String(64),index=True)
    name: Mapped[str] = mapped_column(String(128))
    raw: Mapped[bytes] = mapped_column(LargeBinary)
    payload: Mapped[dict] = mapped_column(JSON)
    __table_args__ = (UniqueConstraint('dataset_id','name'),)


class DatasetRecord(Base):
    __tablename__ = 'dataset_records'
    id: Mapped[str] = mapped_column(String(64),primary_key=True)
    file_id: Mapped[str] = mapped_column(ForeignKey('dataset_files.id'),index=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    timestamp: Mapped[str | None] = mapped_column(String(40),index=True)
    action: Mapped[str | None] = mapped_column(String(40),index=True)
    payload: Mapped[dict] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(64))
    __table_args__ = (UniqueConstraint('file_id','ordinal'),)


class Account(Base):
    __tablename__ = "accounts"
    username: Mapped[str] = mapped_column(String(80), primary_key=True)
    role: Mapped[str] = mapped_column(String(20))
    password_hash: Mapped[str] = mapped_column(Text)
    disabled: Mapped[bool] = mapped_column(default=False)


class LoginSession(Base):
    __tablename__ = "login_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(ForeignKey("accounts.username"))
    expires_at: Mapped[float]
