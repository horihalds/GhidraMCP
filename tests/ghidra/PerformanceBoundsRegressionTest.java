// Headless regression test for performance-bound metadata.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript PerformanceBoundsRegressionTest.java
//
// Verifies that find_similar_functions exposes its candidate/signature caps and that
// list_strings/search_strings expose the 100k defined-data scan cap and truncation state.

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.AnalysisToolService;
import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;

public class PerformanceBoundsRegressionTest extends GhidraScript {

	private static final long BLOCK_BASE = 0x74000000L;

	private Program program;
	private CoreToolService core;
	private AnalysisToolService analysis;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		core = new CoreToolService(provider());
		analysis = new AnalysisToolService(provider());

		ensureBlock();
		seedDefinedData();
		similarFunctionBounds();
		stringScanBounds();

		println("REGRESSION PASSED: performance-bound metadata");
	}

	private void similarFunctionBounds() throws Exception {
		Function first = createFunction("perf_similar_one", 0x100);
		Function second = createFunction("perf_similar_two", 0x200);

		Map<?, ?> result = map(analysis.findSimilarFunctions(program,
			first.getEntryPoint().toString(), null, 0, 100));
		assertNumber(result, "candidate_limit", 500);
		assertNumber(result, "signature_limit", 2048);
		if (!Boolean.FALSE.equals(result.get("truncated"))) {
			fail("expected similar-function scan to be untruncated: " + result);
		}
		Object compared = result.get("candidates_compared");
		if (!(compared instanceof Number number) || number.intValue() < 1
				|| number.intValue() > 500) {
			fail("candidates_compared is outside the bound: " + compared);
		}

		Object rows = result.get("similar_functions");
		if (!(rows instanceof List<?> list)) {
			fail("missing similar_functions list: " + result);
			return;
		}
		boolean found = false;
		for (Object row : list) {
			if (row instanceof Map<?, ?> map
					&& second.getName().equals(map.get("candidate"))) {
				found = true;
				break;
			}
		}
		if (!found) {
			fail("identical function '" + second.getName() + "' was not reported: " + rows);
		}

		println("PASS: similar-function candidate/signature limits are reported");
	}

	private void stringScanBounds() {
		Map<?, ?> listed = map(core.listStrings(program, null, 1, 0, 20));
		assertStringScanMetadata(listed);

		Map<?, ?> searched = map(core.searchStrings(program, "example", false, 0, 20));
		assertStringScanMetadata(searched);

		println("PASS: string tools expose scan and truncation metadata");
	}

	private void assertStringScanMetadata(Map<?, ?> result) {
		assertNumber(result, "scan_limit", 100_000);
		if (!Boolean.FALSE.equals(result.get("truncated"))) {
			fail("expected string scan to be untruncated: " + result);
		}
		Object scanned = result.get("scanned");
		if (!(scanned instanceof Number number) || number.intValue() <= 0) {
			fail("expected scanned > 0: " + result);
		}
	}

	private Function createFunction(String name, long offset) throws Exception {
		Address address = address(BLOCK_BASE + offset);
		int tx = program.startTransaction("Seed performance regression function " + name);
		boolean commit = false;
		try {
			Function function = program.getFunctionManager().createFunction(name, address,
				new AddressSet(address, address), SourceType.USER_DEFINED);
			new DisassembleCommand(address, new AddressSet(address, address), false)
					.applyTo(program, monitor);
			commit = true;
			return function;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void seedDefinedData() throws Exception {
		Address address = address(BLOCK_BASE + 0x300);
		int tx = program.startTransaction("Seed performance regression data");
		boolean commit = false;
		try {
			if (program.getListing().getDefinedDataAt(address) == null) {
				program.getListing().createData(address, ByteDataType.dataType);
			}
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void ensureBlock() throws Exception {
		if (program.getMemory().getBlock("McpPerformanceRegression") != null) {
			return;
		}
		int tx = program.startTransaction("Create performance regression block");
		boolean commit = false;
		try {
			program.getMemory().createInitializedBlock("McpPerformanceRegression",
				address(BLOCK_BASE), 0x1000L, (byte) 0xc3, monitor, false);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private Address address(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private void assertNumber(Map<?, ?> result, String key, int expected) {
		Object value = result.get(key);
		if (!(value instanceof Number number) || number.intValue() != expected) {
			fail("expected " + key + "=" + expected + " but got " + value + ": " + result);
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
