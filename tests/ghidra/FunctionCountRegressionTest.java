// Headless regression test for function-count semantics.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript FunctionCountRegressionTest.java
//
// "function count" means functions defined in program memory. External/import functions are
// reported separately. get_function_count, get_metadata.function_count, and
// list_program_items(kind="methods") must all use that same definition.

import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.Model.ProgramInfo;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Library;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;

public class FunctionCountRegressionTest extends GhidraScript {

	private Program program;
	private CoreToolService core;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		core = new CoreToolService(provider());

		createExternalFunctions();
		assertCountsAgree();

		println("REGRESSION PASSED: function-count semantics");
	}

	private void createExternalFunctions() throws Exception {
		int tx = program.startTransaction("Create function-count regression externals");
		boolean commit = false;
		try {
			Library library = program.getExternalManager()
					.addExternalLibraryName("McpCountRegression", SourceType.USER_DEFINED);
			program.getExternalManager().addExtFunction(library.getName(), "mcp_ext_one", null,
				SourceType.USER_DEFINED);
			program.getExternalManager().addExtFunction(library.getName(), "mcp_ext_two", null,
				SourceType.USER_DEFINED);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void assertCountsAgree() {
		int internal = count(program.getFunctionManager().getFunctions(true));
		int external = count(program.getFunctionManager().getExternalFunctions());
		if (external < 2) {
			fail("expected at least two external functions, found " + external);
		}

		Map<?, ?> functionCount = map(core.getFunctionCount(program));
		assertNumber(functionCount, "count", internal);
		assertNumber(functionCount, "function_count", internal);
		assertNumber(functionCount, "external_function_count", external);
		assertNumber(functionCount, "total_function_count", internal + external);

		Object metadata = core.getMetadata(program);
		if (!(metadata instanceof ProgramInfo info)) {
			fail("get_metadata did not return ProgramInfo: " + metadata);
			return;
		}
		if (info.functionCount() != internal) {
			fail("get_metadata.function_count=" + info.functionCount() + " but methods count="
				+ internal);
		}
		if (info.externalFunctionCount() != external) {
			fail("get_metadata.external_function_count=" + info.externalFunctionCount()
				+ " but actual=" + external);
		}
		if (info.totalFunctionCount() != internal + external) {
			fail("get_metadata.total_function_count=" + info.totalFunctionCount()
				+ " but expected " + (internal + external));
		}

		Map<?, ?> methods = map(core.listProgramItems(program, "methods", 0, 2000));
		assertNumber(methods, "count", internal);
		assertNumber(methods, "total", internal);

		println("PASS: internal=" + internal + " external=" + external
			+ " agree across all three tools");
	}

	private int count(ghidra.program.model.listing.FunctionIterator iterator) {
		int count = 0;
		while (iterator.hasNext()) {
			iterator.next();
			count++;
		}
		return count;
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
