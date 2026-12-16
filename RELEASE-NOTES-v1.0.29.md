# ADR ASM v1.0.29

## Network assessment queue reliability
- Network assessment dispatch now persists the Celery task ID and returns it to the UI/API caller.
- Broker/dispatch failures are recorded as `queue_error` with a finish timestamp rather than leaving a misleading queued record.
- Worker execution checks the persisted assessment state before starting; redelivered tasks do not resurrect cancelled, failed, or completed assessments.
- Startup performs an additive migration for `network_assessments.celery_task_id`.

## Technology Inventory
- Technology observations are grouped by hostname/subdomain in the Asset Group Technologies tab.
- Each subdomain displays its own technology stack, category and confidence. The same product on different hosts remains separate.

## Vulnerabilities / Threat Hunt correlation
- Scanner-detected CVEs now expose an explicit `matched` / `not_matched` Threat Hunt status based on an exact CVE identifier in the local intelligence catalogue.
- Matching records expose advisory title and severity alongside existing CVSS, EPSS, KEV and exploit enrichment.
- Unmatched scanner detections remain visible and are not silently discarded.

## Validation notes
- Backend Python compilation and focused tests were run during packaging.
- Frontend production build status is reported separately; syntax validation is not equivalent to a production bundle build.
