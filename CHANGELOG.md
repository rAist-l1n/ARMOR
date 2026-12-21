# Changelog

## 0.1.0 · 2026-12-21

First stable version of the read-only Windows assessment tool.

- Evaluate 16 controls across 10 areas with local evidence and prioritized recommendations.
- Track coverage separately from pass counts and label supplemental observations.
- Keep Flask at standard privileges and optionally import three elevated provider readings.
- Filter findings and export a self-contained HTML report. Use demo mode for public examples.
- Fix missing Audit Logon readings when the CSV output lacks a usable numeric value. The fallback recognizes English Logon settings.
- Add a regression test for the 12-to-16 evidence transition and audit result.

## 0.1.0-rc2

- Added coverage, standard privilege detection and diagnostic categories.
- Added optional manual JSON transfer for three restricted providers and refused elevated web startup.
- Added five tests for validation, evidence priority, diagnostics, privilege handling and exported coverage.
- Documented Windows download verification.

## 0.1.0-rc1

- Added 16 read-only workstation checks across 10 areas with prioritized recommendations.
- Added a local dashboard, synthetic demo, status filtering and offline HTML reports.
- Added automated rule and route tests, Windows integration smoke test and GitHub Actions workflow.

Known limits include a single in-memory snapshot, one audit subcategory and no automatic remediation. The initial Windows test suite passed locally on Windows PowerShell 5.1.
