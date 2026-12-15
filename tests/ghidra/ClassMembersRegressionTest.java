// Headless regression test for list_class_members namespace resolution.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript ClassMembersRegressionTest.java
//
// Creates a nested namespace ("McpOuter::McpInner") with member functions and verifies that
// list_class_members resolves the ::-qualified name, returns only direct members, and reports
// NOT_FOUND for a missing nested namespace.

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;

public class ClassMembersRegressionTest extends GhidraScript {

	private static final String OUTER = "McpOuter";
	private static final String INNER = "McpInner";
	private static final String QUALIFIED = OUTER + "::" + INNER;
	private static final long OUTER_ENTRY = 0x100800L;
	private static final long INNER_ENTRY_ONE = 0x100840L;
	private static final long INNER_ENTRY_TWO = 0x100880L;
	private static final long BODY_SIZE = 0x20L;

	private Program program;
	private CoreToolService core;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		core = new CoreToolService(provider());

		Namespace outer = ensureNamespace(program.getGlobalNamespace(), OUTER);
		Namespace inner = ensureNamespace(outer, INNER);
		createFunction(outer, "outerMember", OUTER_ENTRY);
		createFunction(inner, "nestedOne", INNER_ENTRY_ONE);
		createFunction(inner, "nestedTwo", INNER_ENTRY_TWO);

		nestedLookupReturnsDirectMembers();
		outerLookupExcludesNestedMembers();
		missingNestedNamespaceIsNotFound();

		println("REGRESSION PASSED: list_class_members nested namespaces");
	}

	private void nestedLookupReturnsDirectMembers() throws Exception {
		Map<?, ?> result = map(core.listClassMembers(program, QUALIFIED));
		Object count = result.get("count");
		if (!(count instanceof Number number) || number.intValue() != 2) {
			fail("expected 2 nested members but got " + count + ": " + result);
		}
		Object members = result.get("members");
		if (!(members instanceof List<?> list)) {
			fail("list_class_members returned no members list: " + result);
			return;
		}
		if (!QUALIFIED.equals(result.get("class"))) {
			fail("expected class=" + QUALIFIED + " but got " + result.get("class"));
		}
		boolean sawOne = false;
		boolean sawTwo = false;
		for (Object member : list) {
			if (!(member instanceof Map<?, ?> row)) {
				fail("member row is not a map: " + member);
				continue;
			}
			if (!QUALIFIED.equals(row.get("namespace"))) {
				fail("member namespace is not '" + QUALIFIED + "': " + row.get("namespace"));
			}
			String name = String.valueOf(row.get("name"));
			if (name.endsWith("::nestedOne")) {
				sawOne = true;
			}
			if (name.endsWith("::nestedTwo")) {
				sawTwo = true;
			}
		}
		if (!sawOne || !sawTwo) {
			fail("nested members missing (nestedOne=" + sawOne + ", nestedTwo=" + sawTwo + "): "
				+ list);
		}
		println("PASS: list_class_members resolves " + QUALIFIED);
	}

	private void outerLookupExcludesNestedMembers() throws Exception {
		Map<?, ?> result = map(core.listClassMembers(program, OUTER));
		Object count = result.get("count");
		if (!(count instanceof Number number) || number.intValue() != 1) {
			fail("outer namespace should have exactly 1 direct member, got " + count + ": "
				+ result);
		}
		Object members = result.get("members");
		if (!(members instanceof List<?> list) || list.isEmpty()) {
			fail("outer namespace returned no members: " + result);
			return;
		}
		Object name = ((Map<?, ?>) list.get(0)).get("name");
		if (name == null || !name.toString().endsWith("::outerMember")) {
			fail("unexpected outer member: " + name);
		}
		println("PASS: list_class_members does not leak nested members into the outer namespace");
	}

	private void missingNestedNamespaceIsNotFound() {
		try {
			core.listClassMembers(program, OUTER + "::McpMissing");
			fail("listing a missing nested namespace should fail");
		}
		catch (McpException expected) {
			if (!"NOT_FOUND".equals(expected.code())) {
				fail("expected NOT_FOUND but got " + expected.code());
			}
		}
		println("PASS: list_class_members reports NOT_FOUND for a missing nested namespace");
	}

	private Namespace ensureNamespace(Namespace parent, String name) throws Exception {
		int tx = program.startTransaction("Create regression namespace " + name);
		boolean commit = false;
		try {
			SymbolTable symbols = program.getSymbolTable();
			Namespace namespace = symbols.getNamespace(name, parent);
			if (namespace == null) {
				namespace = symbols.createNameSpace(parent, name, SourceType.USER_DEFINED);
			}
			commit = true;
			return namespace;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void createFunction(Namespace parent, String name, long entry) throws Exception {
		Address start = program.getAddressFactory().getDefaultAddressSpace().getAddress(entry);
		int tx = program.startTransaction("Create regression member " + name);
		boolean commit = false;
		try {
			FunctionManager functions = program.getFunctionManager();
			Function function = functions.getFunctionAt(start);
			if (function == null) {
				function = functions.createFunction(name, start,
					new AddressSet(start, start.add(BODY_SIZE - 1)), SourceType.USER_DEFINED);
			}
			if (function == null) {
				throw new AssertionError("Could not create function " + name + " at " + start);
			}
			function.setParentNamespace(parent);
			function.setName(name, SourceType.USER_DEFINED);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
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
