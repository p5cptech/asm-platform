# ADR ASM v1.0.21

## Fixes
- Fixed Nmap service inventory parsing when verbose output (`-v`) is enabled.
- Nmap XML is now written to a dedicated temporary report file instead of stdout, keeping verbose console messages separate from the structured XML parser.
- Open ports reported by Nmap (including ports such as 25, 53, 80, 110, 143, 443, 8080 and 8443) can now be parsed and persisted as service records when present in the Nmap XML and associated with an in-scope asset.
- Verbose Nmap output continues to stream to the Execution Console.

## Notes
- This change does not alter the configured port profile. Web ASM uses its configured Nmap profile; Network ASM continues to use its separate full TCP port profile.
- Existing scan records are not automatically reconstructed. Run a new authorized scan after upgrading to populate corrected service records.
