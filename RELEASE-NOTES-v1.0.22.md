# ADR ASM v1.0.22

## Technology inventory quality
- Filtered HTTP response headers and cookie attributes (including `HttpOnly`, `X-XSS-Protection`, and BIG-IP persistence-cookie names) from Technology Inventory.
- Suppressed ambiguous fingerprint strings containing `and/or`, generic DNS response diagnostics, and uncertain protocol guesses such as `smtp?`, `pop3?`, and `imap?`.
- Applied the filter both when ingesting new scanner evidence and when serializing existing database records to API responses. Existing noisy rows remain in the database for evidence retention but are not presented as technologies.
- Preserved real product and platform fingerprints such as WordPress, Bootstrap, jQuery, nginx, and Cloudflare.

## Visual refinement
- Refined the interface to a restrained slate/graphite palette with muted teal accents, clearer panel hierarchy, softer borders, and consistent focus states.
- Kept severity/status colors distinct for operational readability; no bright gradients or decorative effects.

## Notes
- No database volume or scan history is deleted.
- Rebuild `api`, `scan-worker`, and `web` after extracting this release.
