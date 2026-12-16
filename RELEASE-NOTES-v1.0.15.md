# PERIMETER ASM v1.0.15

## Technology Inventory presentation
- Replaced the wide category matrix in Asset Group → Technologies with a readable row-based inventory.
- Each observation now displays hostname, category, technology name with detected version, source, and confidence.
- Example presentation: `Bootstrap 5.0.2`, `WordPress 7.1.5`, `PHP 5.6.2`.
- Version is shown only when scanner evidence provides one; the UI does not infer or fabricate versions.

## Notes
- This release is based on v1.0.14 and retains its backend scanner, URL upsert, and Nmap behavior.
- This build does not include the separate Network ASM module, Threat Hunt global search form, HTTP Security Headers submenu, or ADR logo image asset. Those require additional implementation and/or the actual `adr-logo.png` file; they are not represented as completed in this release.
