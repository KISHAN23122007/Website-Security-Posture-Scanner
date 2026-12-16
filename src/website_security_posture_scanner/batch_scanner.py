"""Bounded batch scan coordinator reusing ScanExecutionService and ScanRepository."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
import math
import time

from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from website_security_posture_scanner.scan_engine import ScanExecutionService, ScanProfile
from website_security_posture_scanner.storage.batch_repository import (
    MAX_BATCH_SITES,
    ScanBatchItemView,
    ScanBatchRepository,
    ScanBatchView,
)
from website_security_posture_scanner.storage.models import MAX_BATCH_WORKERS
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    EntityNotFoundError,
    InvalidStateTransitionError,
    ScanRepository,
    ScanView,
)


def _is_in_memory_sqlite(engine: Engine) -> bool:
    db_name = engine.url.database
    if db_name is None or db_name == "" or db_name == ":memory:":
        return True
    return engine.url.query.get("mode") == "memory"


@dataclass(frozen=True, slots=True)
class BatchExecutionConfig:
    """Bounded concurrency and scheduling controls for Group 6B batch scans."""

    max_workers: int = 1
    max_sites: int = MAX_BATCH_SITES
    inter_site_delay_seconds: float = 0.0

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_workers, bool)
            or not isinstance(self.max_workers, int)
            or not 1 <= self.max_workers <= MAX_BATCH_WORKERS
        ):
            raise ValueError(f"max_workers must be an integer between 1 and {MAX_BATCH_WORKERS}.")
        if (
            isinstance(self.max_sites, bool)
            or not isinstance(self.max_sites, int)
            or not 1 <= self.max_sites <= MAX_BATCH_SITES
        ):
            raise ValueError(f"max_sites must be an integer between 1 and {MAX_BATCH_SITES}.")
        if (
            isinstance(self.inter_site_delay_seconds, bool)
            or not isinstance(self.inter_site_delay_seconds, (int, float))
            or math.isnan(self.inter_site_delay_seconds)
            or math.isinf(self.inter_site_delay_seconds)
            or self.inter_site_delay_seconds < 0.0
        ):
            raise ValueError("inter_site_delay_seconds must be a finite non-negative number.")


@dataclass(frozen=True, slots=True)
class BatchScanItemOutcome:
    """Per-site outcome associating a ScanBatchItemView with any created ScanView."""

    item: ScanBatchItemView
    scan: ScanView | None


@dataclass(frozen=True, slots=True)
class BatchScanOutcome:
    """Complete summary returned after coordinating a multi-site batch run."""

    batch: ScanBatchView
    items: tuple[BatchScanItemOutcome, ...]


class BatchScanService:
    """Coordinates isolated, bounded multi-site scans over ScanExecutionService."""

    def __init__(
        self,
        *,
        batch_repo: ScanBatchRepository,
        scan_repo: ScanRepository,
        scan_service: ScanExecutionService,
        config: BatchExecutionConfig | None = None,
    ) -> None:
        if scan_repo.policy != scan_service.policy:
            raise AuthorizationPolicyError(
                "BatchScanService scan_repo and scan_service policies must match."
            )
        self._batch_repo = batch_repo
        self._scan_repo = scan_repo
        self._scan_service = scan_service
        self._config = BatchExecutionConfig() if config is None else config

    @property
    def config(self) -> BatchExecutionConfig:
        """Return active bounded batch configuration."""
        return self._config

    def _resolve_effective_workers(self, requested_max_workers: int | None) -> int:
        if requested_max_workers is None:
            requested = self._config.max_workers
        else:
            if (
                isinstance(requested_max_workers, bool)
                or not isinstance(requested_max_workers, int)
                or not 1 <= requested_max_workers <= MAX_BATCH_WORKERS
            ):
                raise ValueError(
                    f"max_workers must be an integer between 1 and {MAX_BATCH_WORKERS}."
                )
            requested = min(requested_max_workers, self._config.max_workers)

        # SQLite :memory: databases cannot safely share connections across worker threads.
        if _is_in_memory_sqlite(self._batch_repo.engine):
            return 1
        return requested

    def _safe_fail_item(
        self,
        item_id: int,
        *,
        error_code: str,
        error_message: str,
        scan_id: int | None = None,
        now: datetime | None = None,
    ) -> ScanBatchItemView:
        """Transition a queued/running batch item to 'failed', falling back to scan_id=None on constraint error."""
        try:
            return self._batch_repo.fail_item(
                item_id,
                error_code=error_code,
                error_message=error_message,
                scan_id=scan_id,
                now=now,
            )
        except (InvalidStateTransitionError, SQLAlchemyError):
            if scan_id is None:
                raise
            return self._batch_repo.fail_item(
                item_id,
                error_code=error_code,
                error_message=error_message,
                scan_id=None,
                now=now,
            )

    def _run_single_item(
        self,
        item: ScanBatchItemView,
        *,
        profile: ScanProfile,
        resolved_checks: tuple[str, ...],
        supersede_pending: bool,
        now: datetime | None,
    ) -> BatchScanItemOutcome:
        try:
            self._batch_repo.mark_item_running(item.id, now=now)
        except SQLAlchemyError:
            raise
        except Exception:
            recovered = self._safe_fail_item(
                item.id,
                error_code="batch_item_start_error",
                error_message="Site batch item failed to start cleanly.",
                now=now,
            )
            return BatchScanItemOutcome(item=recovered, scan=None)

        scan: ScanView | None = None
        try:
            if now is None:
                outcome = self._scan_service.trigger_and_run_scan(
                    site_id=item.site_id,
                    profile=profile,
                    requested_checks=resolved_checks,
                    trigger_source="batch",
                    supersede_pending=supersede_pending,
                )
            else:
                queued = self._scan_repo.enqueue_scan(
                    site_id=item.site_id,
                    requested_checks=resolved_checks,
                    trigger_source="batch",
                    supersede_pending=supersede_pending,
                    now=now,
                )
                outcome = self._scan_service.run_queued_scan(queued.id, now=now)
            scan = outcome.scan
        except AuthorizationPolicyError:
            item_status = "blocked"
            err_code = "authorization_blocked"
            err_msg = "Site failed ownership or local-lab authorization checks."
        except EntityNotFoundError:
            item_status = "failed"
            err_code = "site_not_found"
            err_msg = "Registered site does not exist."
        except InvalidStateTransitionError:
            item_status = "failed"
            err_code = "scan_state_conflict"
            err_msg = "Site scan could not start or transition cleanly."
        except SQLAlchemyError:
            raise
        except Exception:
            item_status = "failed"
            err_code = "batch_item_error"
            err_msg = "Site scan execution failed cleanly."
        else:
            err_code = scan.error_code
            err_msg = scan.error_message
            if scan.status == "completed":
                item_status = "completed"
            elif scan.status == "partial":
                item_status = "partial"
                err_code = err_code or "partial_coverage"
                err_msg = err_msg or "One or more checks failed or were incomplete."
            elif scan.status == "aborted":
                item_status = "aborted"
                err_code = scan.abort_reason or err_code or "scan_aborted"
                err_msg = err_msg or "Scan was aborted before completion."
            else:
                item_status = "failed"
                err_code = err_code or "scan_failed"
                err_msg = err_msg or "Scan execution failed."

        scan_id = scan.id if scan is not None else None
        try:
            completed = self._batch_repo.complete_item(
                item.id,
                scan_id=scan_id,
                item_status=item_status,
                error_code=err_code,
                error_message=err_msg,
                now=now,
            )
            return BatchScanItemOutcome(item=completed, scan=scan)
        except SQLAlchemyError:
            raise
        except Exception:
            recovered = self._safe_fail_item(
                item.id,
                error_code="batch_item_completion_error",
                error_message="Site scan finished, but batch item completion persistence failed cleanly.",
                scan_id=scan_id,
                now=now,
            )
            return BatchScanItemOutcome(item=recovered, scan=scan)

    def _reconcile_uncompleted_batch(
        self,
        batch_id: int,
        *,
        outcomes_by_item_id: dict[int, BatchScanItemOutcome],
        now: datetime | None,
    ) -> tuple[ScanBatchView, list[ScanBatchItemView]]:
        """Record any non-terminal batch items as 'failed' and finalize the parent batch."""
        batch_view, persisted_items = self._batch_repo.get_batch(batch_id)
        for p_item in persisted_items:
            if p_item.status in ("queued", "running"):
                recovered = self._safe_fail_item(
                    p_item.id,
                    error_code="batch_item_uncompleted",
                    error_message="Batch item failed during persistence or worker execution.",
                    scan_id=p_item.scan_id,
                    now=now,
                )
                existing_scan = (
                    outcomes_by_item_id[p_item.id].scan
                    if p_item.id in outcomes_by_item_id
                    else None
                )
                outcomes_by_item_id[p_item.id] = BatchScanItemOutcome(
                    item=recovered, scan=existing_scan
                )
        if batch_view.status == "running":
            return self._batch_repo.finalize_batch(batch_id, now=now)
        return batch_view, persisted_items

    def run_batch(
        self,
        *,
        site_ids: Sequence[int],
        profile: ScanProfile = ScanProfile.BASIC,
        requested_checks: Sequence[str] | None = None,
        trigger_source: str = "manual",
        supersede_pending: bool = False,
        max_workers: int | None = None,
        now: datetime | None = None,
    ) -> BatchScanOutcome:
        """Execute a failure-isolated multi-site scan batch with bounded workers."""
        if len(site_ids) > self._config.max_sites:
            raise ValueError(
                f"site_ids cannot exceed configured limit of {self._config.max_sites} sites."
            )
        effective_workers = self._resolve_effective_workers(max_workers)
        resolved_checks = self._scan_service.resolve_checks_for_profile(
            profile,
            requested_checks=requested_checks,
        )

        batch, queued_items = self._batch_repo.create_batch(
            site_ids=site_ids,
            requested_checks=resolved_checks,
            trigger_source=trigger_source,
            profile=profile.value,
            max_workers=effective_workers,
            now=now,
        )
        self._batch_repo.start_batch(batch.id, now=now)

        worker_pool_size = min(effective_workers, len(queued_items))
        outcomes_by_item_id: dict[int, BatchScanItemOutcome] = {}
        infra_error: SQLAlchemyError | None = None
        finalized_pair: tuple[ScanBatchView, list[ScanBatchItemView]] | None = None

        try:
            if worker_pool_size == 1:
                for idx, item in enumerate(queued_items):
                    try:
                        if idx > 0 and self._config.inter_site_delay_seconds > 0.0:
                            time.sleep(self._config.inter_site_delay_seconds)
                        outcome = self._run_single_item(
                            item,
                            profile=profile,
                            resolved_checks=resolved_checks,
                            supersede_pending=supersede_pending,
                            now=now,
                        )
                        outcomes_by_item_id[item.id] = outcome
                    except SQLAlchemyError as exc:
                        if infra_error is None:
                            infra_error = exc
                    except Exception:
                        recovered = self._safe_fail_item(
                            item.id,
                            error_code="batch_item_worker_error",
                            error_message="Batch worker failed unexpectedly while processing site.",
                            now=now,
                        )
                        outcomes_by_item_id[item.id] = BatchScanItemOutcome(
                            item=recovered, scan=None
                        )
            else:
                def _worker(idx: int, item: ScanBatchItemView) -> BatchScanItemOutcome:
                    if idx >= worker_pool_size and self._config.inter_site_delay_seconds > 0.0:
                        time.sleep(self._config.inter_site_delay_seconds)
                    return self._run_single_item(
                        item,
                        profile=profile,
                        resolved_checks=resolved_checks,
                        supersede_pending=supersede_pending,
                        now=now,
                    )

                with ThreadPoolExecutor(max_workers=worker_pool_size) as pool:
                    futures = [
                        (item, pool.submit(_worker, idx, item))
                        for idx, item in enumerate(queued_items)
                    ]
                    for item, future in futures:
                        try:
                            outcomes_by_item_id[item.id] = future.result()
                        except SQLAlchemyError as exc:
                            if infra_error is None:
                                infra_error = exc
                        except Exception:
                            try:
                                recovered = self._safe_fail_item(
                                    item.id,
                                    error_code="batch_item_worker_error",
                                    error_message="Batch worker failed unexpectedly while processing site.",
                                    now=now,
                                )
                                outcomes_by_item_id[item.id] = BatchScanItemOutcome(
                                    item=recovered, scan=None
                                )
                            except SQLAlchemyError as db_exc:
                                if infra_error is None:
                                    infra_error = db_exc
        finally:
            try:
                finalized_pair = self._reconcile_uncompleted_batch(
                    batch.id,
                    outcomes_by_item_id=outcomes_by_item_id,
                    now=now,
                )
            except SQLAlchemyError as reconcile_exc:
                if infra_error is None:
                    infra_error = reconcile_exc

        if infra_error is not None:
            raise infra_error

        assert finalized_pair is not None
        finalized_batch, finalized_items = finalized_pair
        scan_by_item_id = {
            item_id: outcome.scan for item_id, outcome in outcomes_by_item_id.items()
        }
        ordered_outcomes = tuple(
            BatchScanItemOutcome(item=item, scan=scan_by_item_id.get(item.id))
            for item in finalized_items
        )
        return BatchScanOutcome(batch=finalized_batch, items=ordered_outcomes)

    def get_batch(self, batch_id: int) -> BatchScanOutcome:
        """Load persisted batch summary, ordered items, and associated child scans."""
        batch, items = self._batch_repo.get_batch(batch_id)
        item_outcomes = tuple(
            BatchScanItemOutcome(
                item=item,
                scan=(self._scan_repo.get_scan(item.scan_id) if item.scan_id is not None else None),
            )
            for item in items
        )
        return BatchScanOutcome(batch=batch, items=item_outcomes)

    def list_batches(self, *, limit: int = 50) -> list[ScanBatchView]:
        """List persisted batch scan summaries newest-first."""
        return self._batch_repo.list_batches(limit=limit)
