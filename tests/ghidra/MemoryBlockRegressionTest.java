// Headless regression test for memory block lifecycle and overlay semantics.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript MemoryBlockRegressionTest.java
//
// Verifies that block responses carry qualified start/end addresses and address-space names,
// that list_program_items(kind="segments") reports the same fields, that overlay=true creates an
// overlay block whose qualified address resolves, and that delete_memory_block removes both
// normal and overlay blocks.

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramToolService;
import com.lauriewired.ghidramcp.core.ToolSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.listing.Program;

public class MemoryBlockRegressionTest extends GhidraScript {

	private static final String NORMAL_NAME = "McpBlockRegression";
	private static final String OVERLAY_NAME = "McpOverlayRegression";
	private static final long NORMAL_ADDRESS = 0x75000000L;
	private static final long OVERLAY_ADDRESS = 0x76000000L;

	private Program program;
	private ProgramToolService programs;
	private CoreToolService core;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		programs = new ProgramToolService(provider());
		core = new CoreToolService(provider());

		deleteIfPresent(NORMAL_NAME);
		deleteIfPresent(OVERLAY_NAME);

		normalBlockLifecycle();
		overlayBlockLifecycle();
		missingBlockIsNotFound();

		println("REGRESSION PASSED: memory block lifecycle and overlay semantics");
	}

	private void normalBlockLifecycle() throws Exception {
		Map<?, ?> created = map(programs.createMemoryBlock(program, NORMAL_NAME,
			"0x" + Long.toHexString(NORMAL_ADDRESS), 0x100L, true, true, false, "90c3", false));
		assertBlockFields(created, false);
		MemoryBlock block = program.getMemory().getBlock(NORMAL_NAME);
		if (block == null || block.isOverlay()) {
			fail("normal block was not created");
		}
		assertQualifiedStart(created, block);

		Map<?, ?> segments = map(core.listProgramItems(program, "segments", 0, 1000));
		Object items = segments.get("items");
		if (!(items instanceof List<?> list)) {
			fail("list_program_items(segments) returned no items list: " + segments);
			return;
		}
		boolean found = false;
		for (Object item : list) {
			if (item instanceof Map<?, ?> row && NORMAL_NAME.equals(row.get("name"))) {
				found = true;
				assertBlockFields(row, false);
				if (!created.get("qualified_start").equals(row.get("qualified_start"))) {
					fail("segments qualified_start disagrees with create response");
				}
			}
		}
		if (!found) {
			fail("list_program_items(segments) did not include " + NORMAL_NAME);
		}

		Map<?, ?> deleted = map(programs.deleteMemoryBlock(program, NORMAL_NAME));
		if (!Boolean.TRUE.equals(deleted.get("deleted"))) {
			fail("delete_memory_block did not report deleted=true: " + deleted);
		}
		if (program.getMemory().getBlock(NORMAL_NAME) != null) {
			fail("delete_memory_block left " + NORMAL_NAME + " in memory");
		}

		println("PASS: normal block creation, segment response, and deletion");
	}

	private void overlayBlockLifecycle() throws Exception {
		Map<?, ?> created = map(programs.createMemoryBlock(program, OVERLAY_NAME,
			"0x" + Long.toHexString(OVERLAY_ADDRESS), 0x100L, true, true, true, "90c3", true));
		assertBlockFields(created, true);
		MemoryBlock block = program.getMemory().getBlock(OVERLAY_NAME);
		if (block == null || !block.isOverlay()) {
			fail("overlay block was not created");
		}
		assertQualifiedStart(created, block);
		String qualified = String.valueOf(created.get("qualified_start"));
		if (!qualified.contains("::")) {
			fail("overlay qualified_start is not address-space qualified: " + qualified);
		}
		Address parsed = program.getAddressFactory().getAddress(qualified);
		if (parsed == null || !parsed.equals(block.getStart())) {
			fail("qualified_start '" + qualified + "' did not resolve to " + block.getStart());
		}

		Map<?, ?> deleted = map(programs.deleteMemoryBlock(program, OVERLAY_NAME));
		if (!Boolean.TRUE.equals(deleted.get("deleted"))) {
			fail("overlay delete did not report deleted=true: " + deleted);
		}
		if (program.getMemory().getBlock(OVERLAY_NAME) != null) {
			fail("delete_memory_block left overlay " + OVERLAY_NAME + " in memory");
		}

		println("PASS: overlay creation uses a qualified address space and deletes cleanly");
	}

	private void missingBlockIsNotFound() {
		try {
			programs.deleteMemoryBlock(program, "McpDoesNotExist");
			fail("deleting a missing block should fail");
		}
		catch (McpException expected) {
			if (!"NOT_FOUND".equals(expected.code())) {
				fail("expected NOT_FOUND but got " + expected.code());
			}
		}
		println("PASS: delete_memory_block reports NOT_FOUND for a missing block");
	}

	private void assertBlockFields(Map<?, ?> result, boolean overlay) {
		Object value = result.get("overlay");
		if (!(value instanceof Boolean actual) || actual != overlay) {
			fail("expected overlay=" + overlay + " but got " + value + ": " + result);
		}
		Object start = result.get("start");
		Object qualified = result.get("qualified_start");
		Object space = result.get("address_space");
		if (start == null || qualified == null || space == null) {
			fail("block response is missing start/qualified_start/address_space: " + result);
		}
		String prefix = space + "::";
		if (!String.valueOf(qualified).startsWith(prefix)) {
			fail("qualified_start " + qualified + " does not start with " + prefix);
		}
		if (!result.containsKey("qualified_end")) {
			fail("block response is missing qualified_end: " + result);
		}
	}

	private void assertQualifiedStart(Map<?, ?> result, MemoryBlock block) {
		String expected = ToolSupport.qualifiedAddress(block.getStart());
		if (!expected.equals(result.get("qualified_start"))) {
			fail("qualified_start " + result.get("qualified_start") + " does not match " + expected);
		}
		String space = block.getStart().getAddressSpace().getName();
		if (!space.equals(result.get("address_space"))) {
			fail("address_space " + result.get("address_space") + " does not match " + space);
		}
	}

	private void deleteIfPresent(String name) {
		if (program.getMemory().getBlock(name) != null) {
			programs.deleteMemoryBlock(program, name);
		}
	}

	private Map<?, ?> map(Object result) {
		if (!(result instanceof Map<?, ?> map)) {
			fail("expected a map result: " + result);
			return null;
		}
		return map;
	}

	private ProgramProvider provider() {
		return new ProgramProvider() {
			@Override
			public Program getProgram() {
				return program;
			}

			@Override
			public String mode() {
				return "regression";
			}

			@Override
			public Set<String> capabilities() {
				return Set.of();
			}

			@Override
			public <T> T runWrite(Supplier<T> action) {
				return action.get();
			}
		};
	}

	private void fail(String message) {
		throw new AssertionError(message);
	}
}
