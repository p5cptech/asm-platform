# ADR ASM v1.0.25

## UI and reporting improvements

- Technology inventory now renders official Simple Icons SVG masks from jsDelivr Simple Icons 13 for mapped products, with brand-specific colors and a compact initial fallback for unmapped products.
- Desktop sidebar can be collapsed to an icon rail or expanded; the preference persists in browser local storage.
- Individual Tool execution console now exports the captured execution metadata, result summary, errors, and log output as TXT, CSV, or JSON.
- Asset Groups → Domain → Report now offers a print-ready professional landscape report. Use the browser print dialog and select **Save as PDF**. The report includes an executive summary, inventory KPIs, hostname inventory, vulnerability findings, and available snapshot history.

## Notes and limitations

- The PDF export uses the browser's print-to-PDF engine; it does not require a server-side PDF package. Allow pop-ups for the ADR ASM origin when opening the report window.
- Simple Icons are loaded from jsDelivr at render time. If the environment blocks the CDN, the technology name initial is shown as a fallback.
- `vendor_advisories` remains `needs_configuration` until vendor feed endpoints/credentials are supplied. OSV remains `awaiting_package_inventory` until package manifests or package inventory records (PURL, ecosystem, package name and version) are ingested. These states are retained deliberately; product fingerprinting alone is not a reliable substitute for dependency inventory.
- Frontend production build could not be completed in this build environment because npm dependency installation timed out. TSX syntax transpilation completed without parser diagnostics; backend Python syntax compilation passed.
