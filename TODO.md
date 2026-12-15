# GhidraMCP Production Hardening TODO

Status after the 2026-12-15 audit and live re-verification of the 100-tool MCP surface against the
sample Qt binary. The previously installed jar and most fixes are verified; #13 is built and
installed but pending a Ghidra restart. Open items are listed under **Remaining**.

## Fixed and live-verified

- [x] `create_struct` / `recreate_struct` field offsets and total sizes
- [x] `create_struct` / `recreate_struct` with a 1-byte first field at offset 0 (empty structure length mismatch)
- [x] Explicit-offset struct creation
- [x] `add_struct_field` and `modify_struct_field` explicit-offset sizes
- [x] `delete_data_type(force=false)` reports data references
- [x] `set_variables` applies rename + type in one entry
- [x] `get_external_location(library=...)`
- [x] `list_class_members` resolves `::`-qualified namespaces
- [x] `apply_data_type(clear_existing=true)` clears the full existing item, fails on `createData` failure, and reports the applied type/size

Installed jar: `~/.config/ghidra/ghidra_12.2_PUBLIC/Extensions/GhidraMCP/lib/GhidraMCP.jar`

Re-verified live on 2026-12-15 against the previous jar (`a5fda036…291c30`), which matched the built
jar at that time; Ghidra 12.2 was running it in GUI mode, and the headless suite plus pytest pass.
The current build (`cba986ab…a0d67e1`, including #13 quiet mode) is installed but requires a Ghidra
restart before its live checks. The items below under **Remaining** still fail or are not deployed
through MCP.

---

## Remaining — found by live verification on 2026-12-15

### R1. `delete_data_type(force=true)` is not durable after a non-forced refusal (reopens #2)

Observed against the live sample binary:

1. Create struct `McpReproZ` and apply it at `00260100`.
2. `delete_data_type(force=false)` correctly returns `TYPE_IN_USE: Type is referenced by [00260100]`.
3. `delete_data_type(force=true)` returns `deleted:true`, `cleared_data:[00260100]`, and
   `find_data_types` reports total `0`.
4. A later `apply_data_type(00260100, "int")` makes `/McpReproZ` appear in `find_data_types` again.
5. A second force delete removes it again, but a later write (for example
   `delete_memory_block`) can revive it once more.

The headless suite does not cover the failing sequence because it never tests
**non-forced refusal → force delete → later write → type still gone**.

Tasks:
- [ ] Make force deletion durable when it follows a non-forced refusal and a later write.
- [ ] Add a regression: referenced type → non-forced refusal → force delete → later
      `apply_data_type`/write → assert the type is still absent.
- [ ] Assert absence through `find_data_types` (`manager.getAllDataTypes()`) after at least one
      later write, not only immediately after deletion.
- [ ] Re-verify in GUI mode; the current headless assertion does not reproduce the resurrection.

### R2. Failed write transactions can undo later successful edits

Observed with block `McpLiveApplyFail`:

1. `apply_data_type(..., clear_existing=false)` fails with `OPERATION_FAILED`.
2. A following `delete_memory_block` returns `deleted:true` and the segment disappears.
3. On the next read the block and its `Elf64_Ehdr` data item are back; a second delete removes it.

Likely cause: expected failures are implemented by throwing inside a transaction and rolling back.
The rollback appears to be applied lazily and can revert subsequent committed changes. This also
explains the type resurrection in R1.

Tasks:
- [ ] Audit every `write(...)` path that throws for expected validation/refusal:
      `delete_data_type(force=false)`, `apply_data_type(clear_existing=false)`, and any other
      early-exit conflict path.
- [ ] Perform reference/conflict validation outside a write transaction; only open a transaction
      for a mutation that is expected to commit.
- [ ] Add regression: failed `apply_data_type` → successful `delete_memory_block` → assert the
      block stays deleted.
- [ ] Confirm rollback/undo behavior in GUI mode, not only headless.

### R3. MCP server deployment is stale (affects #4 and #11)

The running MCP process was started from `git+https://github.com/horihalds/GhidraMCP` before the
local uncommitted `server.py` changes existed. The jar backend accepts `patch`, but the live MCP
tool silently ignored `patch=true` and returned `patched:false`; live tool descriptions are also
the old versions.

Tasks:
- [ ] Run the MCP server from the local working tree, or commit/push and restart it. Restarting
      the same git-based command will not include uncommitted changes.
- [ ] Verify `disassemble_bytes` exposes `patch` in its schema and that `patch=true` mutates
      through MCP (not just through a direct backend POST).
- [ ] Verify updated descriptions are live for `get_function_count`, `apply_data_type`,
      `delete_data_type`, `list_strings`/`search_strings`, `create_memory_block` /
      `delete_memory_block`, and `get_ui_cursor`.

---

## P0 — correctness blockers

### 1. `apply_data_type(clear_existing=true)` does not reliably replace existing data

**File:** `extension/src/main/java/com/lauriewired/ghidramcp/core/DataTypeToolService.java`

Applying `Elf64_Ehdr` over an existing 4-byte data item returned success but left the old data in place. The method clears code units only and then calls `createData`; if `createData` returns `null`, it still reports the requested type length.

Tasks:
- [x] Determine the full existing data item range (`getDataContaining(addr)`), not just the new type length.
- [x] Clear the existing data/code units over that full range before `createData`.
- [x] Fail with a structured error if `createData` returns `null`.
- [x] Add a regression test: apply a small type over a large existing item, then apply a large type over the small item and verify the listing shows the new type.

Coverage: `tests/ghidra/ApplyDataTypeRegressionTest.java` and `tests/run_headless_regressions.sh` (headless;
also passes against the sample ELF with `REGRESSION_BINARY` set).

Live gap (2026-12-15): the successful replacement path passes, but a failed
`apply_data_type(clear_existing=false)` can leave a deferred rollback that undoes a later successful
`delete_memory_block`; see R2.

### 2. `delete_data_type(force=true)` cleanup is not fully reliable

**File:** `DataTypeToolService.java` → `deleteDataType`

A force-deleted type used by a data item briefly reappeared in `find_data_types` after a later `apply_data_type`; a second force delete removed it. Returning `deleted:true` while the type is still reachable is misleading.

Tasks:
- [x] When `force=true`, clear/replace data items that reference the type before `manager.remove(type)`.
- [x] After removal, verify `ToolSupport.findType(...)` returns null; throw if it does not.
- [x] Return the cleared data addresses in the response.
- [x] Add a regression test with a referenced type: one `force=true` call must remove it and leave no references.

Coverage: `tests/ghidra/DeleteDataTypeRegressionTest.java` via `tests/ghidra/RegressionSuiteTest.java`.
Covers directly applied types, composite fields that nest the type, unreferenced types, the
non-forced refusal path, and the audit repro when force delete is the first delete.

Live gap (2026-12-15): the sequence **non-forced refusal → force delete → later `apply_data_type`
→ type still gone** fails. A force delete that follows a non-forced refusal reports success, but the
type can reappear after the next write; see R1 and R2. The headless suite does not test this order.
This item is not complete until R1 is fixed and covered.

### 3. Variable editing fails on database-only variables

**Files:** `CoreToolService.java` (`setVariables`, `setVariableType`), `GhidraAnalysisService.java` (`renameVariable`, `setLocalVariableType`)

`rename_variables`, `set_variable_type`, and `set_variables` only search the decompiler `HighSymbol` map. Variables present in `Function.getAllVariables()` but not emitted by the decompiler return `NOT_FOUND` (observed on `local_58` and on a synthetic parameter of `001054c0`).

Tasks:
- [x] Fall back to the function database when the decompiler symbol is absent.
- [x] Rename via `Variable.setName(...)` and retype via `Variable.setDataType(...)` with `SourceType.USER_DEFINED`.
- [x] Preserve the current decompiler-based path when available.
- [x] Ensure `batch_rename_function_components` inherits the fallback.
- [x] Add regression tests for a decompiler-visible local, a DB-only local, and a parameter.

Coverage: `tests/ghidra/VariableEditingRegressionTest.java` via `tests/ghidra/RegressionSuiteTest.java`.
The DB-only cases use undefined-typed variables, which the decompiler omits from its local
symbol map. Tests cover `set_variables`, `rename_variables`, `set_variable_type`, and
`batch_rename_function_components`, plus the existing decompiler-visible path.

### 4. `disassemble_bytes` mutates the program

**File:** `CoreToolService.java` → `disassembleBytes`

The tool writes the supplied bytes into program memory, creates an overlay block for unmapped addresses, and fails with `Memory change conflicts with instruction` at an existing instruction.

Tasks:
- [x] Decide intended semantics: read-only disassembly of supplied bytes vs. intentional patch.
- [x] Prefer a temporary/transient decode API that does not modify the program.
- [x] If patching is required, add an explicit `write`/`patch` flag (default false).
- [x] Document that overlay blocks may be created.
- [x] Add tests for an existing instruction, an undefined gap, and an unmapped address.

Semantics: the default is a read-only decode of the supplied bytes using a transient
`InstructionPrototype`/`PseudoInstruction`; it writes no memory and creates no code units or
blocks. `patch=true` (HTTP alias `write=true`) writes and disassembles in place, clearing existing
code units in the range first. Unmapped patch targets get an overlay block; the response reports
`overlay_block` and the qualified `address`. Unknown/truncated bytes report `complete=false` and
`stop_reason`.

Coverage: `tests/ghidra/DisassembleBytesRegressionTest.java` via `tests/ghidra/RegressionSuiteTest.java`.
Covers an existing instruction, an undefined gap, an unmapped address, patch replacement of
existing code, and patch at an unmapped address with an overlay block.

Live status (2026-12-15): the Java backend semantics above pass against the live binary. However,
the running MCP server is stale, does not expose `patch`, and silently ignores `patch=true`; see R3.

---

## P1 — production hardening

### 5. Tighten analysis heuristics

**File:** `AnalysisToolService.java`

- [x] `find_anti_analysis_techniques` flags `QVBoxLayout` as `anti_vm` because `"vbox"` is a substring. Match known VM/anti-VM API names or token boundaries.
- [x] `extract_iocs_with_context` labels `ld-linux-x86-64.so` as a `domain`. Classify URLs, IPs, Windows paths, and Unix paths before the generic domain check.
- [x] Add false-positive regression cases for both tools.

Coverage: `tests/ghidra/AnalysisHeuristicsRegressionTest.java` via `tests/ghidra/RegressionSuiteTest.java`.
Anti-analysis matching now uses case-insensitive word-boundary rules (`\\bVBox\\w*`, etc.), so
`QVBoxLayout`/`QVMwareWidget` are ignored while `VBoxService`/`VMwareTools` are flagged. IOC
matching is ordered URL, IPv4, UNC, Windows drive path, Unix absolute path, then generic domain;
all path types are reported as `path`.

### 6. Make function-count semantics consistent

**Files:** `CoreToolService.java` (`getFunctionCount`), `GhidraAnalysisService.java` (`getProgramInfo`), `listProgramItems`

- [x] Decide whether “total functions” includes external functions.
- [x] Make `get_function_count`, `get_metadata.function_count`, and `list_program_items(kind="methods")` agree, or document the difference explicitly.

Decision: the primary `function_count` / `count` means functions defined in program memory
(`FunctionManager.getFunctions(true)`), matching `list_program_items(kind="methods")`. External
functions are imports and are reported separately. `get_function_count` now also returns
`external_function_count` and `total_function_count`, and `get_metadata` adds
`total_function_count` alongside its existing `function_count` / `external_function_count`.

Coverage: `tests/ghidra/FunctionCountRegressionTest.java` via `tests/ghidra/RegressionSuiteTest.java`.
Creates external functions and verifies all three tools report the same internal count plus the
same external/total counts.

### 7. Performance bounds

- [x] `delete_data_type` scans every defined data item. Add a bounded/reference-indexed path for large programs.
- [x] `find_similar_functions` compares every function with Levenshtein over opcode signatures. Add size caps, a candidate cap, or a call-graph/opcode-index prefilter.
- [x] `list_strings` / `search_strings` currently cap at 100k scanned items; document the cap and expose truncation metadata.

Implementation:
- `delete_data_type` builds a set of type paths that reference the target (transitively, via
  composites/arrays/pointers/typedefs) and uses it for cheap data-item checks. The data scan is
  bounded at 50,000 items; `scanned_data`, `scan_limit`, `scan_truncated`, and
  `referencing_types` are returned. A non-forced deletion refuses if the bounded scan cannot prove
  the type is unreferenced; force deletion still verifies the type is gone.
- `find_similar_functions` caps opcode signatures at 2,048 characters and candidates at 500, caches
  target signatures, and skips pairs whose length difference cannot reach the 0.6 threshold. The
  response reports `candidates_compared`, `candidate_limit`, `signature_limit`, and `truncated`.
- `list_strings` / `search_strings` report `scanned`, `scan_limit` (100,000), and `truncated`;
  their MCP docstrings document the cap.

Coverage: `tests/ghidra/DeleteDataTypeRegressionTest.java` (index/scan metadata, pointer/array
references) and `tests/ghidra/PerformanceBoundsRegressionTest.java` (similar-function and string
scan bounds) via `tests/ghidra/RegressionSuiteTest.java`.

### 8. Memory block lifecycle and overlay semantics

**File:** `ProgramToolService.java`

- [x] Add a `delete_memory_block` tool (there is currently no MCP way to remove a block).
- [x] Document that `overlay=true` creates a new address space and requires `BlockName::address` for reads.
- [x] Return the qualified start address in all block responses.

Implementation: `delete_memory_block(name)` removes normal and overlay blocks and returns the
removed block's metadata. `create_memory_block`, `set_memory_block`, `list_program_items(kind="segments")`,
and the internal segment listing now report `qualified_start` / `qualified_end` in the explicit
`SpaceName::offset` form plus `address_space` and `overlay`. The MCP docstring for
`create_memory_block` explains that overlay blocks create a new address space and must be read via
the qualified address (use the response's `address_space` / `qualified_start`).

Coverage: `tests/ghidra/MemoryBlockRegressionTest.java` via `tests/ghidra/RegressionSuiteTest.java`.
Covers normal/overlay create, qualified segment responses, qualified address resolution, deletion,
and missing-block `NOT_FOUND`.

Live gap (2026-12-15): a block deleted right after a failed `apply_data_type` can reappear with its
data item because of the deferred rollback; see R2. The normal and overlay lifecycle paths otherwise
pass live.

### 9. External location address lookup

**File:** `CoreToolService.java` → `getExternalLocation`

- [x] Support unresolved external locations whose `ExternalLocation.getAddress()` is null by matching external symbol addresses (e.g. `EXTERNAL:00000001`) or import names.

Implementation: the manager's `getExternalLocations(address)` index only matches resolved locations
(it compares the requested address against the null `getAddress()` of unresolved imports), so the
lookup now iterates external symbols and accepts either the resolved program address or the
`EXTERNAL`-space address. Name lookup matches `getLabel()` or `getOriginalImportedName()`, and the
library filter is applied case-insensitively to both the exact and partial-name paths. Responses
add `external_space_address`, `address_space`, and `resolved`; `list_program_items(kind="external_locations")`
exposes `external_space_address` / `resolved` as well.

Coverage: `tests/ghidra/ExternalLocationRegressionTest.java` via `tests/ghidra/RegressionSuiteTest.java`.
Covers unresolved lookup by EXTERNAL-space address, name, and original imported name, resolved
lookup by program address, library listing, and the unknown-address case. Also live-checked
against the real imports of `/bin/true` (the five unresolved imports at `EXTERNAL:00000001`–`00000005`
all resolve by address and by name).

### 13. Quiet MCP edits: suppress Auto Analysis Summary focus stealing

**Files:** `GhidraMCPPlugin.java`, `GuiProgramProvider.java`, `QuietAnalysis.java`

MCP writes run on the Swing EDT and trigger Ghidra auto-analysis. When analyzers log warnings or
errors, `AutoAnalysisPlugin.analysisEnded` opens a modal `Auto Analysis Summary` dialog, which brings
the CodeBrowser to the front. Synthetic MCP edits (overlay blocks, generated code/data) can produce
those messages repeatedly.

Tasks:
- [x] Add a `Quiet MCP edits` tool option (default `true`) under `GhidraMCP HTTP Server`.
- [x] Before each MCP write, insert a listener ahead of `AutoAnalysisPlugin` so the message log is
      inspected/cleared first.
- [x] Suppress only analysis that ends within two minutes of an MCP write; preserve manual analysis
      summaries outside that window.
- [x] Copy suppressed messages to the normal Ghidra log before clearing them.
- [x] Add a headless regression for the suppression policy
      (`tests/ghidra/QuietAnalysisRegressionTest.java`).
- [ ] Rebuild/reinstall the extension and live-verify that MCP edits no longer raise the CodeBrowser
      or show the `Auto Analysis Summary` dialog.
- [ ] Verify that disabling `Quiet MCP edits` restores the stock summary dialog.

Coverage: `QuietAnalysisRegressionTest` checks pending suppression, disabled mode, and expiry outside
the window. It runs from `RegressionSuiteTest`. The extension built successfully with the new class
(`cba986ab…a0d67e1`) and that jar is installed; live GUI verification is pending a Ghidra restart.

---

## P2 — test, docs, polish

### 10. Commit automated regression coverage

The repo’s pytest suite only validates MCP tool registration and parameter forwarding with a fake backend. Java service behavior has only the `apply_data_type` headless regression so far.

- [x] Add a headless Ghidra regression suite (the temporary `McpFixTest.java` is a starting point) covering:
  - [x] `apply_data_type` replacement (`tests/ghidra`, `tests/run_headless_regressions.sh`)
  - [x] struct create/recreate/add/modify sizes and offsets (`tests/ghidra/StructEditingRegressionTest.java`)
  - [x] data-type reference refusal and force deletion (`tests/ghidra/DeleteDataTypeRegressionTest.java`)
  - [x] variable rename/retype on decompiler-visible and DB-only variables (`tests/ghidra/VariableEditingRegressionTest.java`)
  - [x] `disassemble_bytes` read-only vs patch semantics (`tests/ghidra/DisassembleBytesRegressionTest.java`)
  - [x] quiet auto-analysis summary policy (`tests/ghidra/QuietAnalysisRegressionTest.java`)
  - [x] analysis false positives for anti-analysis and IOC extraction (`tests/ghidra/AnalysisHeuristicsRegressionTest.java`)
  - [x] function-count consistency across `get_function_count`, metadata, and methods (`tests/ghidra/FunctionCountRegressionTest.java`)
  - [x] performance-bound metadata for data type deletion, similar functions, and string scans (`tests/ghidra/PerformanceBoundsRegressionTest.java`)
  - [x] memory block lifecycle, qualified addresses, and overlay deletion (`tests/ghidra/MemoryBlockRegressionTest.java`)
  - [x] external-location queries (`tests/ghidra/ExternalLocationRegressionTest.java`)
  - [x] nested `list_class_members` (`tests/ghidra/ClassMembersRegressionTest.java`)
- [x] Add a CI job that runs `buildExtension`, the headless suite, and pytest.

Coverage: `StructEditingRegressionTest` asserts explicit and sequential field offsets plus total
sizes for `create_struct`, `recreate_struct`, `add_struct_field`, and `modify_struct_field`.
`ClassMembersRegressionTest` creates an `McpOuter::McpInner` namespace and verifies qualified
resolution, direct-member-only listing, and `NOT_FOUND` for a missing nested namespace. Both run
from `RegressionSuiteTest`. `.github/workflows/regression.yml` downloads Ghidra 12.2, builds the
extension, runs `tests/run_headless_regressions.sh` with `SKIP_BUILD=1`, then runs `uv run pytest`.

Live-verification gap (2026-12-15): the suite passes, but it does not cover the failing sequences in
R1/R2 (non-forced refusal → force delete → later write; failed write transaction → later successful
delete). Add those regressions before considering this item complete.

### 11. Documentation

- [x] Document destructive tools: `disassemble_bytes`, `apply_data_type`, `delete_data_type`, `create_memory_block`, `delete_memory_block`, `set_image_base`, `close_program`.
- [x] Document that changes are unsaved until `save_program` is called.
- [x] Note the `get_ui_cursor` GUI-only capability.

Coverage: `README.md` has a "Tool Safety" section with a destructive-tool table (effect plus
guard/recovery) and the GUI-only note, and the MCP `INSTRUCTIONS` call out in-memory-only edits.
The `server.py` docstrings for `disassemble_bytes`, `apply_data_type`, `delete_data_type`,
`save_program`, `save_all_programs`, `close_program`, `create_memory_block`,
`delete_memory_block`, `set_image_base`, and `get_ui_cursor` state the destructive behavior, the
overlay/address semantics, and that changes persist only after `save_program` /
`save_all_programs`.

Live deployment gap (2026-12-15): those `server.py` docstrings are correct in the working tree, but
the running MCP server is still the git-HEAD version and serves the old descriptions; see R3.
Documentation is not considered delivered until the updated server is deployed.

### 12. Error-code polish

- [x] `delete_data_type` returns `NAME_CONFLICT` for an in-use type; consider `TYPE_IN_USE` or `REFERENCED_TYPE`.
- [x] Review other conflict uses for consistency.

Implementation: `McpException.typeInUse(...)` adds the `TYPE_IN_USE` code (HTTP 409) and
`delete_data_type` now uses it when a non-forced deletion finds references, keeping `NAME_CONFLICT`
for actual name collisions. The remaining `conflict(...)` call sites are all name collisions:
`create_struct` / `create_enum` for an existing type at the target category, and the decompiler and
database variable-rename paths (plus the `DuplicateNameException` translation) for a duplicate
variable name. The `delete_data_type` MCP docstring documents `TYPE_IN_USE`.

Coverage: `tests/ghidra/DeleteDataTypeRegressionTest.java` asserts the non-forced refusal returns
`TYPE_IN_USE` and names the referencing address.

---

## Verification note

Live re-verification on 2026-12-15 used the previous installed jar (`a5fda036…291c30`), which was
identical to `extension/build/libs/GhidraMCP.jar` at that time, against the sample ELF. The headless
suite and pytest pass, and the fixed items above were confirmed live.

The live program was left clean: no `Mcp*` test types or probe blocks remain, the data-item and
segment counts are back to `1297` and `34`, `Elf64_Ehdr` is restored at `00100000`, and the `entry`
signature is back to `undefined entry(void)`. All probe edits were in-memory only; nothing was saved.

However, R1 and R2 are still open. Until they are fixed, a force delete that follows a non-forced
refusal is not durable, and a failed write transaction can undo a later successful block deletion.
The headless suite does not exercise those sequences. If the undo history must be guaranteed clean,
reopen the program without saving (assuming no real unsaved work).

The quiet-mode build (`cba986ab…a0d67e1`) is installed but not yet live-verified. After restarting
Ghidra, enable/leave `Quiet MCP edits` on and confirm that MCP edits no longer open the Auto Analysis
Summary dialog; toggling the option off should restore the stock dialog.
