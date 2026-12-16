# ADR ASM v1.0.23

## UI refresh
- Refined dark graphite / near-black visual hierarchy to align with the supplied Dettack reference screenshots while retaining ADR branding and restrained red accents.
- Improved panel contrast, typography, table density, and subtle borders without decorative gradients.

## Nmap and output handling
- Full Scan Nmap now scans all TCP ports (`-p- --open`) with service/version detection and XML persistence.
- Removed the resolved-IP target-count cap. Batches remain only as a command-size/operational grouping mechanism; every batch is processed.
- Removed the application-level Nmap execution timeout and Nmap stage deadline. Long-running Nmap scans are allowed to finish.
- Removed the scanner output line-count kill switch.
- Removed the 999,999-row Scan Detail API cap and frontend live-console state truncation.
- Removed Network Assessment log-list truncation.
- Nmap XML remains separate from verbose live output; XML parser persists open ports/services.

## Operational notes
- Full-port scans can take substantially longer and produce large database/log volumes. Run only against explicitly authorized scope.
- Database/storage capacity and browser memory remain finite even though application-level line caps have been removed.
- No Docker volumes or existing database records are deleted by this release.
