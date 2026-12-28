# Changelog

## 0.2.0 - 2026-12-28

### Added

* Dashboard: sort processes by risk (R). Flagged processes move to the top.
* Dashboard: inspect the selected process (Enter). The panel shows its parent, signature, sockets,
  risk score and the evidence behind it, including signals too weak to raise an alert.
* Dashboard: filter processes as you type (/) by name, PID or user.
* Dashboard: recent CPU and RAM history next to the live meters.
* New logo and application icon. `scripts/build_brand_assets.py` generates both; it needs the
  optional `brand` extra.

### Changed

* The RISK column shows the score as well as the severity.
* The activity panel shows one line per event and leaves out the startup inventory.
* Process names and remote addresses have more room. The network panel hides its STATE column in
  terminals narrower than 140 columns.
* The key hints adapt to the terminal width and always keep Quit visible.
* Esc closes an open dialog or panel first, then clears the filter, and only then quits.
* New dashboard colours to match the logo.

### Fixed

* The network panel no longer labels connections "LOW" risk when nothing has assessed them.
* The advice for rule NET-001 and the notes in `inspect` no longer describe baselines and risk
  scoring as future features.
* The integration tests now pass with Python from the Microsoft Store.
