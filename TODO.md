# GhidraMCP Production Hardening TODO

Open work after the 2026-12-15 audit and live re-verification of the 100-tool MCP surface against the
sample Qt binary. Completed and live-verified items have been removed.

The running GUI has the relocation-task fix (`50017abc8e268913…6cefd5bfb2a561b`) loaded and
live-verified. The MCP server source matches the working tree.

## Remaining

### 13. Quiet MCP edits: live verification

All 101 MCP tools were exercised on 2026-12-15. Quiet mode now reinstalls its `ErrorDisplay` before
every write, logs info/warning/error displays during the two-minute post-write window instead of
showing their modal dialogs, and delegates to Ghidra's normal display when quiet mode is off or
expired.

Live results:

- 97 non-destructive tools: no focus.
- `save_program`, `save_all_programs`: no focus.
- `set_image_base` both directions: no focus, no active-window transition, no relocation-fixup
  background task, and the error display logged as suppressed each time.
- `close_program`: no focus, closed without a save prompt, and reported
  `unsaved_changes_discarded:true`.

`reanalyze` calls `AutoAnalysisManager.reAnalyzeAll(null)` and live tests confirmed
`full_reanalysis:true`. The analyzer tasks ran, but no `AutoAnalysisManager` message was produced,
so the Auto Analysis Summary-specific path is still not reached live.

Tasks:
- [x] Make `reanalyze` schedule a full re-analysis so a summary-producing analyzer can run on demand.
- [x] Exercise all 101 MCP tools; none raised the CodeBrowser after the relocation-task fix.
- [x] Suppress MCP-window modal error displays, including the `set_image_base` relocation-fixup dialog.
- [x] Reinstall the quiet `ErrorDisplay` before every write and verify the suppression log marker.
- [x] Make `close_program` close without a GUI save prompt and report discarded changes.
- [x] Verify `set_image_base` no longer raises CodeBrowser in either direction with `50017abc…`.
- [ ] Find a live MCP edit that produces an `AutoAnalysisManager` message, then verify quiet mode
      suppresses the summary without bringing the CodeBrowser forward.
- [ ] Verify that disabling `Quiet MCP edits` restores the stock dialogs for those sequences.

The current live program has unsaved relocation-fixup bookmarks from the image-base round trip;
reopen it without saving to discard them.
