# PERIMETER ASM v1.0.13

## Nmap scan profile

- Nmap now executes with the exact profile `nmap -sV -v <target>`; extra port-selection, XML-output, timing and retry flags are no longer appended.
- Nmap uses its default port selection (the 1,000 most common TCP ports) and does not perform an all-port scan (`-p-`).
- Full Scan passes resolved, in-scope IP addresses as target arguments in bounded batches.
- The scanner parses Nmap's normal verbose output to retain open-port, service and disclosed version observations.
- Regression tests cover the exact single-target command, multi-target batches, and text-output service parsing.

## Validation

- Backend tests: 45 passed, 1 skipped.
