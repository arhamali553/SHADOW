"""Assessment engine: background task management with timeouts and cancellation.

Provides:
- Target registration and ownership verification
- Authorized scope enforcement (only local dev targets allowed)
- Assessment lifecycle (pending -> running -> completed/failed/cancelled)
- Background task execution with timeout and cancellation support
- Passive security header analysis via PassiveAnalyzer

No exploitation, brute force, credential extraction, or unrestricted network
scanning is performed.
"""

import asyncio
import threading
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

from app.core.config import settings
from app.core.database import db
from app.crud.assessment import (
    COLLECTION_ASSESSMENTS,
    create_target,
    get_target,
    get_targets_by_owner,
    delete_target,
    create_assessment,
    get_assessment,
    get_assessments_by_owner,
    update_assessment_status,
    cancel_assessment,
    create_finding,
    count_findings_by_assessment,
)
from app.services.passive_analyzer import PassiveAnalyzer

# In-memory registry of running assessment tasks: assessment_id -> task info
_running_tasks: dict[str, dict] = {}
_tasks_lock = threading.Lock()


class AssessmentEngine:
    """Manages assessment lifecycle and background execution."""

    def __init__(self) -> None:
        self.analyzer = PassiveAnalyzer()

    # ------------------------------------------------------------------
    # Target management
    # ------------------------------------------------------------------

    def is_host_authorized(self, host: str) -> bool:
        """Return True if the host is in the allowed targets list.

        Only explicitly configured local development targets may be assessed.
        """
        host = host.strip().lower()
        allowed = [h.strip().lower() for h in settings.assessment_allowed_hosts if h.strip()]
        return host in allowed

    def register_target(
        self,
        host: str,
        port: int,
        protocol: str,
        description: str,
        owner_id: str,
    ) -> dict:
        """Register a new assessment target after scope verification."""
        if not self.is_host_authorized(host):
            raise ValueError(
                f"Host '{host}' is not in the authorized targets list. "
                f"Allowed: {settings.assessment_allowed_hosts}"
            )

        target_data = {
            "host": host,
            "port": port,
            "protocol": protocol,
            "description": description,
            "owner_id": owner_id,
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
        }
        inserted_id = create_target(target_data)
        return {
            "id": str(inserted_id),
            "host": host,
            "port": port,
            "protocol": protocol,
            "description": description,
            "owner_id": owner_id,
            "created_at": target_data["created_at"],
            "updated_at": target_data["updated_at"],
        }

    def list_targets(self, owner_id: str) -> list[dict]:
        """List all targets owned by a user."""
        targets = get_targets_by_owner(owner_id)
        return targets

    def remove_target(self, target_id: str, owner_id: str) -> bool:
        """Delete a target if owned by the user."""
        target = get_target(target_id)
        if target is None:
            return False
        if target.get("owner_id") != owner_id:
            return False
        return delete_target(target_id)

    # ------------------------------------------------------------------
    # Assessment management
    # ------------------------------------------------------------------

    def create_assessment_record(
        self, target_id: str, owner_id: str
    ) -> dict:
        """Create a new pending assessment record."""
        # Verify target exists and is owned by user
        target = get_target(target_id)
        if target is None:
            raise ValueError("Target not found")
        if target.get("owner_id") != owner_id:
            raise ValueError("Target not owned by this user")

        assessment_data = {
            "target_id": target_id,
            "owner_id": owner_id,
            "status": "pending",
            "created_at": datetime.now(timezone.utc),
            "started_at": None,
            "completed_at": None,
            "error_message": None,
        }
        inserted_id = create_assessment(assessment_data)
        return {
            "id": str(inserted_id),
            "target_id": target_id,
            "owner_id": owner_id,
            "status": "pending",
            "created_at": assessment_data["created_at"],
            "started_at": None,
            "completed_at": None,
            "error_message": None,
            "findings_count": 0,
        }

    def get_assessment_record(self, assessment_id: str, owner_id: str) -> dict | None:
        """Get an assessment record if owned by the user."""
        assessment = get_assessment(assessment_id)
        if assessment is None:
            return None
        if assessment.get("owner_id") != owner_id:
            return None
        return self._assessment_to_dict(assessment)

    def list_assessments(self, owner_id: str) -> list[dict]:
        """List all assessments owned by a user."""
        assessments = get_assessments_by_owner(owner_id)
        return [self._assessment_to_dict(a) for a in assessments]

    def cancel_assessment_record(self, assessment_id: str, owner_id: str) -> bool:
        """Cancel an assessment if owned by the user and still running."""
        assessment = get_assessment(assessment_id)
        if assessment is None:
            return False
        if assessment.get("owner_id") != owner_id:
            return False
        if assessment.get("status") not in ("pending", "running"):
            return False

        # Signal cancellation to the background task
        with _tasks_lock:
            task_info = _running_tasks.get(assessment_id)
            if task_info:
                task_info["cancelled"] = True

        return cancel_assessment(assessment_id)

    # ------------------------------------------------------------------
    # Background execution
    # ------------------------------------------------------------------

    def start_assessment(self, assessment_id: str) -> None:
        """Start a background assessment task (non-blocking)."""
        assessment = get_assessment(assessment_id)
        if assessment is None:
            return
        if assessment.get("status") != "pending":
            return

        target = get_target(assessment["target_id"])
        if target is None:
            update_assessment_status(
                assessment_id, "failed", error_message="Target not found"
            )
            return

        url = f"{target.get('protocol', 'https')}://{target['host']}:{target['port']}/"

        # Mark running
        update_assessment_status(
            assessment_id,
            "running",
            started_at=datetime.now(timezone.utc),
        )

        with _tasks_lock:
            _running_tasks[assessment_id] = {
                "cancelled": False,
                "thread": None,
            }

        thread = threading.Thread(
            target=self._run_assessment,
            args=(assessment_id, url, target),
            daemon=True,
        )
        with _tasks_lock:
            _running_tasks[assessment_id]["thread"] = thread
        thread.start()

    def _run_assessment(self, assessment_id: str, url: str, target: dict) -> None:
        """Execute the assessment in a background thread."""
        try:
            # Check for cancellation before starting
            if self._is_cancelled(assessment_id):
                update_assessment_status(assessment_id, "cancelled")
                return

            # Fetch HTTP response headers (passive - no body processing)
            try:
                req = Request(url, headers={"User-Agent": "SHADOW-Assessment-Bot/1.0"})
                with urlopen(req, timeout=settings.assessment_timeout_seconds) as response:
                    headers = dict(response.headers)
                    status_code = response.getcode()
            except HTTPError as e:
                # HTTPError still has headers; we can analyze them
                headers = dict(e.headers) if hasattr(e, "headers") else {}
                status_code = e.code
            except URLError as e:
                update_assessment_status(
                    assessment_id,
                    "failed",
                    error_message=f"Failed to reach target: {e.reason}",
                    completed_at=datetime.now(timezone.utc),
                )
                return
            except Exception as e:
                update_assessment_status(
                    assessment_id,
                    "failed",
                    error_message=f"Request error: {str(e)}",
                    completed_at=datetime.now(timezone.utc),
                )
                return

            # Check for cancellation after fetch
            if self._is_cancelled(assessment_id):
                update_assessment_status(assessment_id, "cancelled")
                return

            # Run passive analyzer on the headers
            self.analyzer.set_response(url, headers)
            raw_findings = self.analyzer.analyze()

            # Persist findings
            for finding in raw_findings:
                finding_doc = {
                    "assessment_id": assessment_id,
                    "title": finding["title"],
                    "description": finding["description"],
                    "severity": finding["severity"],
                    "evidence": finding["evidence"],
                    "remediation": finding["remediation"],
                    "timestamp": datetime.now(timezone.utc),
                }
                create_finding(finding_doc)

            # Finalize assessment
            findings_count = count_findings_by_assessment(assessment_id)
            update_assessment_status(
                assessment_id,
                "completed",
                completed_at=datetime.now(timezone.utc),
            )
            # Update findings count via direct field set
            self._set_findings_count(assessment_id, findings_count)

        except Exception as exc:  # noqa: BLE001
            update_assessment_status(
                assessment_id,
                "failed",
                error_message=str(exc),
                completed_at=datetime.now(timezone.utc),
            )
        finally:
            with _tasks_lock:
                _running_tasks.pop(assessment_id, None)

    def _is_cancelled(self, assessment_id: str) -> bool:
        with _tasks_lock:
            task_info = _running_tasks.get(assessment_id)
            if task_info:
                return task_info.get("cancelled", False)
        return False

    def _set_findings_count(self, assessment_id: str, count: int) -> None:
        from bson import ObjectId
        from app.core.database import db as database
        collection = database.get_collection(COLLECTION_ASSESSMENTS)
        collection.update_one(
            {"_id": ObjectId(assessment_id)},
            {"$set": {"findings_count": count}},
        )

    def _assessment_to_dict(self, doc: dict) -> dict:
        return {
            "id": str(doc.get("_id", doc.get("id", ""))),
            "target_id": doc.get("target_id", ""),
            "owner_id": doc.get("owner_id", ""),
            "status": doc.get("status", "pending"),
            "created_at": doc.get("created_at"),
            "started_at": doc.get("started_at"),
            "completed_at": doc.get("completed_at"),
            "error_message": doc.get("error_message"),
            "findings_count": doc.get("findings_count", 0),
        }


engine = AssessmentEngine()
