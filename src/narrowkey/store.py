"""Durable task limits. The journal is also the grant audit log, next to refusals."""

import fcntl
import sqlite3
from collections.abc import Generator
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from typing import Literal

from narrowkey.policy import Decision, Denied, Model, Scope, Task

type Stage = Literal["task", "policy", "limits", "approval", "issuance", "stale", "grant", "s3"]


class Attempt(Model):
    description: str
    issuer: str
    scope: Scope
    decision: Decision
    digest: str
    expires: datetime
    status: Literal["pending", "unknown", "issued", "failed"] = "pending"
    key: str | None = None


class Denial(Model):
    """A refused request. Kept apart from attempts so it never counts against limits."""

    status: Literal["denied"] = "denied"
    at: datetime
    stage: Stage
    scope: Scope | None = None
    detail: str | None = None


class Store:
    def __init__(self, directory: Path):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory = directory
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tasks(
                    id TEXT PRIMARY KEY, task TEXT NOT NULL, region TEXT NOT NULL,
                    closed INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS attempts(
                    task_id TEXT NOT NULL, description TEXT PRIMARY KEY, entry TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS by_task ON attempts(task_id);
                CREATE TABLE IF NOT EXISTS denials(task_id TEXT NOT NULL, entry TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS denials_by_task ON denials(task_id);
            """)

    @contextmanager
    def transaction(self) -> Generator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.directory / "broker.sqlite")) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @contextmanager
    def issuing(self, task: Task) -> Generator[None]:
        # Serialize STS across server processes without holding a SQLite transaction
        # over a network call. Close and reviews can still proceed independently.
        with (self.directory / f"{task.id}.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def register(self, task: Task, region: str) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO tasks(id,task,region) VALUES(?,?,?)",
                (task.id, task.model_dump_json(), region),
            )

    def close(self, task_id: str) -> None:
        with self.transaction() as db:
            if not db.execute("UPDATE tasks SET closed=1 WHERE id=?", (task_id,)).rowcount:
                raise Denied

    def task(self, task_id: str) -> tuple[Task, str]:
        with self.transaction() as db:
            row = db.execute("SELECT task,region FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not row:
                raise Denied
            return Task.model_validate_json(row[0]), row[1]

    @staticmethod
    def active(db: sqlite3.Connection, task: Task, at: datetime) -> int:
        left = int((task.deadline - at).total_seconds())
        if left < 1 or db.execute("SELECT closed FROM tasks WHERE id=?", (task.id,)).fetchone() != (
            0,
        ):
            raise Denied
        return left

    def history(self, task: Task, at: datetime) -> tuple[Attempt, ...]:
        with self.transaction() as db:
            rows = db.execute(
                "SELECT entry FROM attempts WHERE task_id=? ORDER BY rowid", (task.id,)
            ).fetchall()
            entries = []
            for row in rows:
                item = Attempt.model_validate_json(row[0])
                if item.status == "pending" and at >= item.expires:
                    item = item.model_copy(update={"status": "unknown"})
                    self.write(db, item)
                entries.append(item)
            return tuple(entries)

    def deny(self, task: Task, denial: Denial) -> None:
        with self.transaction() as db:
            db.execute("INSERT INTO denials VALUES(?,?)", (task.id, denial.model_dump_json()))

    def denials(self, task: Task) -> tuple[Denial, ...]:
        with self.transaction() as db:
            rows = db.execute(
                "SELECT entry FROM denials WHERE task_id=? ORDER BY rowid", (task.id,)
            ).fetchall()
        return tuple(Denial.model_validate_json(row[0]) for row in rows)

    @staticmethod
    def write(db: sqlite3.Connection, entry: Attempt) -> None:
        db.execute(
            "UPDATE attempts SET entry=? WHERE description=?",
            (entry.model_dump_json(), entry.description),
        )

    def resolve(self, entry: Attempt, key: str | None, expires: datetime | None = None) -> None:
        with self.transaction() as db:
            row = db.execute(
                "SELECT entry FROM attempts WHERE description=?", (entry.description,)
            ).fetchone()
            current = Attempt.model_validate_json(row[0])
            if current.status in ("pending", "unknown"):
                self.write(
                    db,
                    current.model_copy(
                        update={
                            "status": "issued" if key else "failed",
                            "key": key,
                            "expires": expires or current.expires,
                        }
                    ),
                )
