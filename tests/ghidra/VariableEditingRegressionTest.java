// Headless regression test for variable rename/retype fallbacks.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript VariableEditingRegressionTest.java
//
// The decompiler omits database variables whose type is undefined. These cases must fall back
// to Function.getAllVariables()/Variable.setName/setDataType:
//   - a decompiler-visible local (the existing path must keep working),
//   - database-only locals through setVariables, rename_variables, and set_variable_type,
//   - a database-only parameter through batch_rename_function_components.

import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;

public class VariableEditingRegressionTest extends GhidraScript {

	private static final long BLOCK_BASE = 0x70000000L;
	private static final long VISIBLE_OFFSET = 0x100L;
	private static final long DB_ONLY_OFFSET = 0x200L;
	private static final long PARAM_OFFSET = 0x300L;

	private Program program;
	private CoreToolService core;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		core = new CoreToolService(provider());

		ensureScratchBlock();
		decompilerVisibleLocal();
		databaseOnlyLocal();
		databaseOnlyParameter();

		println("REGRESSION PASSED: variable rename/retype fallback");
	}

	private void decompilerVisibleLocal() throws Exception {
		Function f = seedFunction("var_visible", VISIBLE_OFFSET, function -> {
			function.addLocalVariable(new LocalVariableImpl("visible_local",
				IntegerDataType.dataType, 0, program), SourceType.USER_DEFINED);
		});
		assertDecompilerVariable(f, "visible_local", true);

		core.setVariables(program, entry(f), "[{\"name\":\"visible_local\","
			+ "\"new_name\":\"visible_renamed\",\"type\":\"uint\"}]");
		assertNoVariable(f, "visible_local");
		assertVariable(f, "visible_renamed", "uint");

		println("PASS: decompiler-visible local renamed and retyped");
	}

	private void databaseOnlyLocal() throws Exception {
		Function f = seedFunction("var_db_only", DB_ONLY_OFFSET, function -> {
			function.addLocalVariable(new LocalVariableImpl("db_only_local",
				Undefined4DataType.dataType, 0, program), SourceType.USER_DEFINED);
			function.addLocalVariable(new LocalVariableImpl("db_only_rename",
				Undefined4DataType.dataType, 4, program), SourceType.USER_DEFINED);
			function.addLocalVariable(new LocalVariableImpl("db_only_type",
				Undefined4DataType.dataType, 8, program), SourceType.USER_DEFINED);
		});
		assertDecompilerVariable(f, "db_only_local", false);
		assertDecompilerVariable(f, "db_only_rename", false);
		assertDecompilerVariable(f, "db_only_type", false);

		core.setVariables(program, entry(f), "[{\"name\":\"db_only_local\","
			+ "\"new_name\":\"db_only_renamed\",\"type\":\"uint\"}]");
		assertNoVariable(f, "db_only_local");
		assertVariable(f, "db_only_renamed", "uint");

		core.renameVariables(program, entry(f), null, "db_only_rename", "db_only_renamed2");
		assertNoVariable(f, "db_only_rename");
		assertVariable(f, "db_only_renamed2", "undefined4");

		core.setVariableType(program, entry(f), "db_only_type", "uint");
		assertVariable(f, "db_only_type", "uint");

		println("PASS: database-only locals renamed and retyped through every tool");
	}

	private void databaseOnlyParameter() throws Exception {
		Function f = seedFunction("var_param", PARAM_OFFSET, function -> {
			function.addParameter(new ParameterImpl("db_only_param",
				Undefined4DataType.dataType, program), SourceType.USER_DEFINED);
		});
		assertDecompilerVariable(f, "db_only_param", false);

		Object result = core.batchRenameFunctionComponents(program, entry(f), null, null,
			"[{\"name\":\"db_only_param\",\"new_name\":\"db_only_param_renamed\","
				+ "\"type\":\"int\"}]");
		if (!(result instanceof Map<?, ?>)) {
			fail("batch_rename_function_components did not return a map: " + result);
		}
		assertNoVariable(f, "db_only_param");
		assertVariable(f, "db_only_param_renamed", "int");
		if (!f.getSignature().getPrototypeString().contains("int db_only_param_renamed")) {
			fail("function signature did not adopt the parameter rename/type: "
				+ f.getSignature().getPrototypeString());
		}

		println("PASS: database-only parameter renamed and retyped via batch components");
	}

	private Function seedFunction(String name, long offset, SeedAction seed) throws Exception {
		Address address = address(BLOCK_BASE + offset);
		int tx = program.startTransaction("Seed variable regression function " + name);
		boolean commit = false;
		try {
			Function function = program.getFunctionManager().createFunction(name, address,
				new AddressSet(address, address), SourceType.USER_DEFINED);
			seed.add(function);
			commit = true;
			return function;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void ensureScratchBlock() throws Exception {
		Address start = address(BLOCK_BASE);
		if (program.getMemory().getBlock("McpVariableRegression") != null) {
			return;
		}
		int tx = program.startTransaction("Create variable regression block");
		boolean commit = false;
		try {
			program.getMemory().createInitializedBlock("McpVariableRegression", start, 0x1000L,
				(byte) 0xc3, monitor, false);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private Address address(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private String entry(Function function) {
		return function.getEntryPoint().toString();
	}

	private void assertVariable(Function function, String name, String expectedType) {
		Variable variable = variable(function, name);
		if (variable == null) {
			fail("variable '" + name + "' not found; variables=" + names(function));
		}
		String actual = variable.getDataType().getDisplayName();
		if (!expectedType.equals(actual)) {
			fail("variable '" + name + "' has type " + actual + " but expected " + expectedType);
		}
	}

	private void assertNoVariable(Function function, String name) {
		if (variable(function, name) != null) {
			fail("variable '" + name + "' still exists; variables=" + names(function));
		}
	}

	private Variable variable(Function function, String name) {
		for (Variable variable : function.getAllVariables()) {
			if (variable.getName().equals(name)) {
				return variable;
			}
		}
		return null;
	}

	private void assertDecompilerVariable(Function function, String name, boolean expected) {
		Set<String> symbols = decompilerSymbols(function);
		boolean present = symbols.contains(name);
		if (present != expected) {
			fail("decompiler symbol '" + name + "' present=" + present + " but expected "
				+ expected + "; symbols=" + symbols);
		}
	}

	private Set<String> decompilerSymbols(Function function) {
		DecompInterface decomp = new DecompInterface();
		try {
			if (!decomp.openProgram(program)) {
				fail("decompiler could not open program: " + decomp.getLastMessage());
			}
			DecompileResults results = decomp.decompileFunction(function, 120, monitor);
			if (results == null || !results.decompileCompleted()) {
				fail("decompilation of " + function.getName() + " failed: "
					+ (results == null ? "no result" : results.getErrorMessage()));
			}
			HighFunction high = results.getHighFunction();
			Set<String> names = new HashSet<>();
			var iterator = high.getLocalSymbolMap().getSymbols();
			while (iterator.hasNext()) {
				HighSymbol symbol = iterator.next();
				names.add(symbol.getName());
			}
			return names;
		}
		finally {
			decomp.dispose();
		}
	}

	private String names(Function function) {
		StringBuilder builder = new StringBuilder();
		for (Variable variable : function.getAllVariables()) {
			if (builder.length() > 0) {
				builder.append(", ");
			}
			builder.append(variable.getName()).append(':')
					.append(variable.getDataType().getDisplayName());
		}
		return builder.toString();
	}

	@FunctionalInterface
	private interface SeedAction {
		void add(Function function) throws Exception;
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
