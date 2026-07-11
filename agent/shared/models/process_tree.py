from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class ProcessState(str, Enum):
    RUNNING = "running"
    SLEEPING = "sleeping"
    STOPPED = "stopped"
    ZOMBIE = "zombie"
    UNKNOWN = "unknown"


class MemoryRegion(BaseModel):
    """Région mémoire d'un processus (pour détection d'injection)."""

    start: str  # hex addr
    end: str  # hex addr
    perms: str  # ex: rwx, r-x, rw-
    offset: int
    pathname: str


class FileDescriptor(BaseModel):
    fd: int
    type: str  # socket, file, pipe, etc.
    target: str  # socket:[inode], /path/to/file


class ProcessNode(BaseModel):
    """Nœud dans l'arbre des processus."""

    pid: int
    ppid: int
    name: str
    cmdline: str
    state: ProcessState
    username: str
    cpu_percent: float
    mem_rss_bytes: int
    created_at: datetime | None = None
    threads: int = 0
    open_fds: list[FileDescriptor] = Field(default_factory=list)
    memory_regions: list[MemoryRegion] = Field(default_factory=list)
    children: list[ProcessNode] = Field(default_factory=list)


class ProcessSnapshot(BaseModel):
    """Snapshot complet de l'arbre des processus à un instant T."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=datetime.now)
    total_processes: int = 0
    roots: list[ProcessNode] = Field(default_factory=list)


class ChangeType(str, Enum):
    CREATED = "created"
    TERMINATED = "terminated"
    MODIFIED = "modified"
    SUSPICIOUS_RELATION = "suspicious_relation"
    NETWORK_NEW = "network_new"


class ProcessDelta(BaseModel):
    """Différence entre deux snapshots (pour analyse différentielle)."""

    change_type: ChangeType
    pid: int
    name: str
    detail: str
    previous_state: Optional[dict] = None
    current_state: Optional[dict] = None
    severity_hint: float = 0.0  # 0.0 = normal, 1.0 = très suspect


class DifferentialAnalysis(BaseModel):
    """Résultat de l'analyse différentielle entre deux snapshots."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=datetime.now)
    snapshot_before_id: str
    snapshot_after_id: str
    deltas: list[ProcessDelta] = Field(default_factory=list)
    total_changes: int = 0
    suspicious_count: int = 0
    llm_analysis: Optional[str] = None
    threat_level: Optional[str] = None
