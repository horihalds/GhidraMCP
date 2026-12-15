// Headless regression test for structure creation and editing sizes/offsets.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript StructEditingRegressionTest.java
//
// Covers create_struct with both explicit and sequential field offsets, recreate_struct
// replacement, add_struct_field append/explicit insertion, and modify_struct_field retyping
// and movement. Each case asserts the reported size and the component offsets stored in the
// data type manager, not just the tool response.

import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.DataTypeToolService;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ToolSupport;

import ghidra.app.script.GhidraScript;
import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.framework.model.TransactionInfo;
import ghidra.framework.model.TransactionListener;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Program;

public class StructEditingRegressionTest extends GhidraScript {

	private static final String OFFSETS_STRUCT = "McpStructOffsets";
	private static final String SEQUENTIAL_STRUCT = "McpStructSequential";
	private static final String RECREATE_STRUCT = "McpStructRecreate";
	private static final String ADD_STRUCT = "McpStructAdd";
	private static final String MODIFY_STRUCT = "McpStructModify";
	private static final String REFUSAL_STRUCT = "McpStructRefusal";

	private Program program;
	private DataTypeToolService service;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		service = new DataTypeToolService(provider());

		createWithExplicitOffsets();
		createWithSequentialOffsets();
		recreateReplacesFields();
		addFieldAppendsAndInserts();
		modifyFieldRetypesAndMoves();
		modifyMissingFieldIsNotFound();
		refusedStructEditsOpenNoTransaction();

		println("REGRESSION PASSED: struct create/recreate/add/modify sizes and offsets");
	}

	private void createWithExplicitOffsets() throws Exception {
		removeType(OFFSETS_STRUCT);
		String fields = "[{\"name\":\"tag\",\"type\":\"byte\"},"
			+ "{\"name\":\"value\",\"type\":\"int\",\"offset\":8},"
			+ "{\"name\":\"flags\",\"type\":\"short\",\"offset\":12},"
			+ "{\"name\":\"tail\",\"type\":\"byte\",\"offset\":14}]";
		Map<?, ?> result = map(service.createStruct(program, OFFSETS_STRUCT, fields, false, null));
		assertNumber(result, "size", 15);
		assertNumber(result, "field_count", 4);

		Structure structure = structure(OFFSETS_STRUCT);
		assertStructureSize(structure, 15, "create_struct explicit offsets");
		assertComponent(structure, 0, 1, "tag");
		assertComponent(structure, 8, 4, "value");
		assertComponent(structure, 12, 2, "flags");
		assertComponent(structure, 14, 1, "tail");

		println("PASS: create_struct explicit offsets and total size");
	}

	private void createWithSequentialOffsets() throws Exception {
		removeType(SEQUENTIAL_STRUCT);
		String fields = "[{\"name\":\"first\",\"type\":\"char\"},"
			+ "{\"name\":\"second\",\"type\":\"int\"},"
			+ "{\"name\":\"third\",\"type\":\"short\"}]";
		Map<?, ?> result = map(service.createStruct(program, SEQUENTIAL_STRUCT, fields, false,
			null));
		assertNumber(result, "size", 7);
		assertNumber(result, "field_count", 3);

		Structure structure = structure(SEQUENTIAL_STRUCT);
		assertStructureSize(structure, 7, "create_struct sequential offsets");
		assertComponent(structure, 0, 1, "first");
		assertComponent(structure, 1, 4, "second");
		assertComponent(structure, 5, 2, "third");

		println("PASS: create_struct sequential offsets stay packed");
	}

	private void recreateReplacesFields() throws Exception {
		removeType(RECREATE_STRUCT);
		map(service.createStruct(program, RECREATE_STRUCT,
			"[{\"name\":\"old\",\"type\":\"byte\"}]", false, null));
		Structure before = structure(RECREATE_STRUCT);
		assertStructureSize(before, 1, "seed struct before recreate");

		String fields = "[{\"name\":\"value\",\"type\":\"int\"},"
			+ "{\"name\":\"extra\",\"type\":\"byte\",\"offset\":8}]";
		Map<?, ?> result = map(service.recreateStruct(program, RECREATE_STRUCT, fields, null));
		assertNumber(result, "size", 9);
		assertNumber(result, "field_count", 2);

		Structure after = structure(RECREATE_STRUCT);
		assertStructureSize(after, 9, "recreate_struct");
		assertComponent(after, 0, 4, "value");
		assertComponent(after, 8, 1, "extra");
		for (DataTypeComponent component : after.getDefinedComponents()) {
			if ("old".equals(component.getFieldName())) {
				fail("recreate_struct kept the previous 'old' field");
			}
		}

		println("PASS: recreate_struct replaces fields and size");
	}

	private void addFieldAppendsAndInserts() throws Exception {
		removeType(ADD_STRUCT);
		map(service.createStruct(program, ADD_STRUCT, "[{\"name\":\"base\",\"type\":\"int\"}]",
			false, null));

		Map<?, ?> appended = map(service.addStructField(program, ADD_STRUCT, "tail", "short", -1,
			"appended"));
		assertNumber(appended, "size", 6);
		Structure structure = structure(ADD_STRUCT);
		assertStructureSize(structure, 6, "add_struct_field append");
		assertComponent(structure, 0, 4, "base");
		assertComponent(structure, 4, 2, "tail");

		Map<?, ?> inserted = map(service.addStructField(program, ADD_STRUCT, "gap", "byte", 16,
			"explicit"));
		assertNumber(inserted, "size", 17);
		structure = structure(ADD_STRUCT);
		assertStructureSize(structure, 17, "add_struct_field explicit offset");
		assertComponent(structure, 16, 1, "gap");

		Map<?, ?> middle = map(service.addStructField(program, ADD_STRUCT, "middle", "int", 8,
			null));
		assertNumber(middle, "size", 21);
		structure = structure(ADD_STRUCT);
		assertComponent(structure, 8, 4, "middle");
		assertComponent(structure, 20, 1, "gap");

		println("PASS: add_struct_field append and explicit offsets");
	}

	private void modifyFieldRetypesAndMoves() throws Exception {
		removeType(MODIFY_STRUCT);
		map(service.createStruct(program, MODIFY_STRUCT, "[{\"name\":\"a\",\"type\":\"int\"},"
			+ "{\"name\":\"b\",\"type\":\"int\"}]", false, null));
		Structure structure = structure(MODIFY_STRUCT);
		assertStructureSize(structure, 8, "seed modify struct");
		assertComponent(structure, 0, 4, "a");
		assertComponent(structure, 4, 4, "b");

		Map<?, ?> moved = map(service.modifyStructField(program, MODIFY_STRUCT, "b", "c", "short",
			8, "moved"));
		assertNumber(moved, "size", 10);
		structure = structure(MODIFY_STRUCT);
		assertStructureSize(structure, 10, "modify_struct_field move");
		assertComponent(structure, 8, 2, "c");
		assertNoComponent(structure, "b");

		Map<?, ?> retyped = map(service.modifyStructField(program, MODIFY_STRUCT, "a", "renamed",
			"byte", -1, null));
		structure = structure(MODIFY_STRUCT);
		assertComponent(structure, 0, 1, "renamed");
		assertNoComponent(structure, "a");
		Object size = retyped.get("size");
		if (!(size instanceof Number number) || number.intValue() < 10) {
			fail("modify_struct_field shrank the structure below its previous length: " + size);
		}

		println("PASS: modify_struct_field rename, retype, and move");
	}

	private void modifyMissingFieldIsNotFound() {
		try {
			service.modifyStructField(program, MODIFY_STRUCT, "does_not_exist", "x", "int", -1,
				null);
			fail("modifying a missing field should fail");
		}
		catch (McpException expected) {
			if (!"NOT_FOUND".equals(expected.code())) {
				fail("expected NOT_FOUND but got " + expected.code());
			}
		}
		println("PASS: modify_struct_field reports NOT_FOUND for a missing field");
	}

	/**
	 * R2 audit: duplicate-type conflicts, unknown field types, and missing fields are all refused
	 * before a write transaction opens.
	 */
	private void refusedStructEditsOpenNoTransaction() throws Exception {
		removeType(REFUSAL_STRUCT);
		map(service.createStruct(program, REFUSAL_STRUCT, "[{\"name\":\"a\",\"type\":\"int\"}]",
			false, null));
		TransactionCounter counter = new TransactionCounter();
		program.addTransactionListener(counter);
		try {
			expectCode("NAME_CONFLICT",
				() -> service.createStruct(program, REFUSAL_STRUCT,
					"[{\"name\":\"b\",\"type\":\"int\"}]", false, null));
			expectCode("NOT_FOUND",
				() -> service.createStruct(program, "McpStructUnknownField",
					"[{\"name\":\"b\",\"type\":\"McpNoSuchType\"}]", false, null));
			expectCode("NOT_FOUND",
				() -> service.modifyStructField(program, REFUSAL_STRUCT, "missing", "x", "int",
					-1, null));
		}
		finally {
			program.removeTransactionListener(counter);
		}
		if (counter.started != 0) {
			fail("pre-mutation struct refusals opened " + counter.started + " transaction(s)");
		}
		removeType(REFUSAL_STRUCT);
		println("PASS: pre-mutation struct refusals open no transaction");
	}

	private void expectCode(String code, ThrowingAction action) throws Exception {
		try {
			action.run();
			fail("expected " + code + " but the call succeeded");
		}
		catch (McpException expected) {
			if (!code.equals(expected.code())) {
				fail("expected " + code + " but got " + expected.code());
			}
		}
	}

	@FunctionalInterface
	private interface ThrowingAction {
		void run() throws Exception;
	}

	/** Counts started transactions without changing write behavior. */
	private static final class TransactionCounter implements TransactionListener {
		int started;

		@Override
		public void transactionStarted(DomainObjectAdapterDB domainObj, TransactionInfo tx) {
			started++;
		}

		@Override
		public void transactionEnded(DomainObjectAdapterDB domainObj) {
		}

		@Override
		public void undoStackChanged(DomainObjectAdapterDB domainObj) {
		}

		@Override
		public void undoRedoOccurred(DomainObjectAdapterDB domainObj) {
		}
	}

	private void removeType(String name) {
		DataType existing = ToolSupport.findType(program.getDataTypeManager(), name);
		if (existing == null) {
			return;
		}
		int tx = program.startTransaction("Remove regression struct " + name);
		boolean commit = false;
		try {
			program.getDataTypeManager().remove(existing);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private Structure structure(String name) {
		DataType type = ToolSupport.findType(program.getDataTypeManager(), name);
		if (!(type instanceof Structure structure)) {
			fail("expected structure '" + name + "' but found " + type);
			return null;
		}
		return structure;
	}

	private void assertStructureSize(Structure structure, int expected, String what) {
		if (structure.getLength() != expected) {
			fail(what + ": expected size " + expected + " but got " + structure.getLength());
		}
	}

	private void assertComponent(Structure structure, int offset, int length, String name) {
		DataTypeComponent component = componentAt(structure, offset);
		if (component == null) {
			fail("no component at offset " + offset + " (" + name + "); components: "
				+ describe(structure));
			return;
		}
		if (component.getLength() != length) {
			fail("component at offset " + offset + " ('" + name + "') expected length " + length
				+ " but got " + component.getLength());
		}
		if (!name.equals(component.getFieldName())) {
			fail("component at offset " + offset + " expected name '" + name + "' but got '"
				+ component.getFieldName() + "'");
		}
	}

	private void assertNoComponent(Structure structure, String name) {
		for (DataTypeComponent component : structure.getDefinedComponents()) {
			if (name.equals(component.getFieldName())) {
				fail("component '" + name + "' is still present; components: "
					+ describe(structure));
			}
		}
	}

	private DataTypeComponent componentAt(Structure structure, int offset) {
		for (DataTypeComponent component : structure.getDefinedComponents()) {
			if (component.getOffset() == offset) {
				return component;
			}
		}
		return null;
	}

	private String describe(Structure structure) {
		StringBuilder text = new StringBuilder();
		for (DataTypeComponent component : structure.getDefinedComponents()) {
			if (text.length() > 0) {
				text.append(", ");
			}
			text.append(component.getOffset()).append(':')
				.append(component.getFieldName()).append('(')
				.append(component.getLength()).append(')');
		}
		return text.toString();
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
