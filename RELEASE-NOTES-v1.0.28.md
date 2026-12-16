# ADR ASM v1.0.28 — Administrator Scan Cancellation

## Added
- Administrators can cancel queued or running scan jobs from **Scan Management → Execution History**.
- Administrators can also cancel active jobs from **Asset Group → Scan History**.
- Cancellation is enforced by the API; non-admin users receive HTTP 403.
- Cancellation requests are recorded in Activity & Audit and appended to the job execution log.
- Celery task identifiers are persisted in scan job parameters for revoking queued work.
- Running scanner workflows poll the database cancellation state between output reads and stop their active CLI process group with SIGTERM (and SIGKILL fallback).
- Workers atomically claim jobs only when they have not already been cancelled, preventing a queued cancelled job from switching back to running.
- Cancelled jobs retain their history, logs and already-persisted scan evidence; they are not deleted.

## Operational notes
- Cancellation is cooperative for running jobs: the API marks the job cancelled immediately, and the scanner stops at its next cancellation checkpoint. A currently running CLI process is terminated as a process group.
- Jobs queued before this release may not have a stored Celery task ID; their database cancellation flag is still checked when the worker starts them.
- Cancellation does not cancel unrelated intelligence syncs or network assessment jobs.

## Validation
- Backend Python compile check: performed during packaging.
- ZIP integrity check: performed during packaging.
- Frontend production build: only report as verified if the deployment environment completes `npm run build`.
