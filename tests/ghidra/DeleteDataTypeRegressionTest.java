// Headless regression test for delete_data_type(force=true) cleanup.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript DeleteDataTypeRegressionTest.java
//
// The test verifies that a type directly applied to a data item, a type referenced through a
// composite field, and an unreferenced type are all fully removed by a single force deletion.
// It also verifies that a later apply_data_type cannot revive the deleted type and that a
// non-forced deletion still refuses while leaving the type and its data item intact.

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.DataTypeToolService;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ToolSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

public class DeleteDataTypeRegressionTest extends GhidraScript {

	private static final long BASE = 0x100000L;
	private static final long SCRATCH_SIZE = 0x200L;
	private static final CategoryPath CATEGORY = new CategoryPath("/McpRegression");

	private Program program;
	private Listing listing;
	private Address base;
	private DataTypeManager manager;
	private DataTypeToolService service;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		listing = program.getListing();
		base = program.getAddressFactory().getDefaultAddressSpace().getAddress(BASE);
		manager = program.getDataTypeManager();
		service = new DataTypeToolService(provider());

		forceDeleteReferencedType();
		forceDeleteNestedReference();
		forceDeletePointerAndArrayReferences();
		forceDeleteUnreferencedType();
		refuseWithoutForce();

		removeRegressionTypes();
		println("REGRESSION PASSED: delete_data_type force cleanup");
	}

	private void forceDeleteReferencedType() throws Exception {
		clearScratch();
		DataType type = createType("McpForceDeleteReferenced");
		apply(base, type);
		assertUsesType(listing.getDefinedDataAt(base), type, "seeded referenced data item");

		Map<?, ?> result = map(service.deleteDataType(program, type.getName(), true));
		assertDeleted(result);
		assertScanMetadata(result);
		if (!clearedAddresses(result).contains(base.toString())) {
			fail("cleared_data did not include " + base + ": " + clearedAddresses(result));
		}
		assertTypeGone(type);
		if (listing.getDefinedDataAt(base) != null) {
			fail("force delete left a data item at " + base);
		}

		// Reproduces the audit report: a later apply_data_type must not revive the type.
		service.applyDataType(program, base.toString(), "int", true);
		assertTypeGone(type);
		assertAbsentFromFindDataTypes(type);

		println("PASS: force delete cleared a referenced data item and the type stayed deleted");
	}

	private void forceDeleteNestedReference() throws Exception {
		clearScratch();
		DataType inner = createType("McpForceDeleteInner");
		StructureDataType outer = new StructureDataType(CATEGORY, "McpForceDeleteOuter", 0, manager);
		outer.add(inner, inner.getLength(), "inner", null);
		DataType outerType = manager.addDataType(outer, null);
		if (outerType == null) {
			fail("could not add the outer structure");
		}
		apply(base, outerType);
		assertUsesType(listing.getDefinedDataAt(base), outerType, "seeded nested data item");

		Map<?, ?> result = map(service.deleteDataType(program, inner.getName(), true));
		assertDeleted(result);
		assertScanMetadata(result);
		Object referencingTypes = result.get("referencing_types");
		if (!(referencingTypes instanceof List<?> list)
				|| !list.contains(outerType.getPathName())) {
			fail("referencing_types did not include " + outerType.getPathName() + ": "
				+ referencingTypes);
		}
		if (!clearedAddresses(result).contains(base.toString())) {
			fail("cleared_data did not include the composite data item at " + base + ": "
				+ clearedAddresses(result));
		}
		assertTypeGone(inner);
		if (listing.getDefinedDataAt(base) != null) {
			fail("composite data item containing the deleted type was not cleared");
		}
		if (ToolSupport.findType(manager, outerType.getPathName()) == null) {
			fail("the containing structure was deleted along with its field type");
		}

		println("PASS: force delete cleared a composite data item that nested the type");
	}

	private void forceDeletePointerAndArrayReferences() throws Exception {
		clearScratch();
		DataType type = createType("McpForceDeletePointer");
		Address pointerAddress = base;
		Address arrayAddress = base.add(8);
		int tx = program.startTransaction("Seed pointer/array data type references");
		boolean commit = false;
		try {
			if (listing.createData(pointerAddress, new PointerDataType(type, manager)) == null) {
				fail("could not create pointer data for the regression type");
			}
			if (listing.createData(arrayAddress, new ArrayDataType(type, 2, -1, manager)) == null) {
				fail("could not create array data for the regression type");
			}
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}

		Map<?, ?> result = map(service.deleteDataType(program, type.getName(), true));
		assertDeleted(result);
		assertScanMetadata(result);
		if (listing.getDefinedDataAt(pointerAddress) != null) {
			fail("force delete left pointer data at " + pointerAddress);
		}
		if (listing.getDefinedDataAt(arrayAddress) != null) {
			fail("force delete left array data at " + arrayAddress);
		}
		assertTypeGone(type);

		println("PASS: force delete cleared pointer and array data references");
	}

	private void forceDeleteUnreferencedType() throws Exception {
		clearScratch();
		DataType type = createType("McpForceDeleteUnreferenced");

		Map<?, ?> result = map(service.deleteDataType(program, type.getName(), true));
		assertDeleted(result);
		if (!clearedAddresses(result).isEmpty()) {
			fail("unreferenced deletion cleared data unexpectedly: " + clearedAddresses(result));
		}
		assertTypeGone(type);

		println("PASS: force delete removed an unreferenced type without clearing data");
	}

	private void refuseWithoutForce() throws Exception {
		clearScratch();
		DataType type = createType("McpForceDeleteRefused");
		apply(base, type);

		try {
			service.deleteDataType(program, type.getName(), false);
			fail("non-forced deletion of a referenced type should fail");
		}
		catch (McpException expected) {
			if (!"TYPE_IN_USE".equals(expected.code())) {
				fail("expected TYPE_IN_USE but got " + expected.code());
			}
			if (!expected.getMessage().contains(base.toString())) {
				fail("conflict message does not name the referencing data address: "
					+ expected.getMessage());
			}
		}
		if (ToolSupport.findType(manager, type.getPathName()) == null) {
			fail("refused deletion removed the type anyway");
		}
		assertUsesType(listing.getDefinedDataAt(base), type, "data item after refused deletion");

		// Clean up the still-referenced type with a force delete, then confirm the data is gone.
		Map<?, ?> result = map(service.deleteDataType(program, type.getName(), true));
		assertDeleted(result);
		assertTypeGone(type);

		// R1 regression: a forced delete that follows a non-forced refusal must stay durable
		// across a later write. A rolled-back refusal transaction used to be able to revive it.
		service.applyDataType(program, base.toString(), "int", true);
		assertTypeGone(type);
		assertAbsentFromFindDataTypes(type);

		println("PASS: non-forced deletion refused and preserved the type and data");
	}

	private void apply(Address address, DataType type) {
		Object result = service.applyDataType(program, address.toString(), type.getName(), true);
		if (!(result instanceof Map<?, ?>)) {
			fail("applyDataType did not return a map: " + result);
		}
		if (listing.getDefinedDataAt(address) == null) {
			fail("applyDataType did not create data at " + address);
		}
	}

	private DataType createType(String name) {
		StructureDataType structure = new StructureDataType(CATEGORY, name, 0, manager);
		structure.add(ByteDataType.dataType, 1, "value", null);
		DataType created = manager.addDataType(structure, null);
		if (created == null) {
			fail("could not add regression type " + name);
		}
		return created;
	}

	private void clearScratch() throws Exception {
		int tx = program.startTransaction("Clear delete_data_type regression scratch space");
		boolean commit = false;
		try {
			listing.clearCodeUnits(base, base.add(SCRATCH_SIZE - 1), false);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void removeRegressionTypes() throws Exception {
		List<DataType> types = new ArrayList<>();
		manager.getAllDataTypes(types);
		int tx = program.startTransaction("Remove delete_data_type regression types");
		boolean commit = false;
		try {
			for (DataType type : types) {
				if (type.getCategoryPath().equals(CATEGORY)) {
					manager.remove(type);
				}
			}
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void assertDeleted(Map<?, ?> result) {
		if (!Boolean.TRUE.equals(result.get("deleted"))) {
			fail("expected deleted=true in response: " + result);
		}
		if (!Boolean.TRUE.equals(result.get("force"))) {
			fail("expected force=true in response: " + result);
		}
	}

	private void assertScanMetadata(Map<?, ?> result) {
		Object limit = result.get("scan_limit");
		if (!(limit instanceof Number number) || number.intValue() != 50_000) {
			fail("expected scan_limit=50000 in response: " + result);
		}
		if (!Boolean.FALSE.equals(result.get("scan_truncated"))) {
			fail("expected scan_truncated=false in response: " + result);
		}
		Object scanned = result.get("scanned_data");
		if (!(scanned instanceof Number number) || number.intValue() <= 0) {
			fail("expected scanned_data > 0 in response: " + result);
		}
	}

	private List<?> clearedAddresses(Map<?, ?> result) {
		Object value = result.get("cleared_data");
		if (!(value instanceof List<?> list)) {
			fail("expected a cleared_data list in response: " + result);
			return null;
		}
		return list;
	}

	/** Asserts absence through the find_data_types tool, which walks manager.getAllDataTypes(). */
	private void assertAbsentFromFindDataTypes(DataType type) {
		Map<?, ?> result = map(service.findDataTypes(program, type.getName(), null, 0, 0));
		Object rows = result.get("data_types");
		if (!(rows instanceof List<?> list)) {
			fail("find_data_types did not return a data_types list: " + result);
			return;
		}
		for (Object row : list) {
			if (row instanceof Map<?, ?> map && type.getPathName().equals(map.get("path"))) {
				fail("find_data_types still reports the deleted type: " + row);
			}
		}
	}

	private void assertTypeGone(DataType type) {
		String path = type.getPathName();
		DataType found = ToolSupport.findType(manager, path);
		if (found != null) {
			fail("type is still present after deletion: " + found.getPathName());
		}
		if (manager.contains(type)) {
			fail("data type manager still contains the deleted type: " + path);
		}
		Set<DataType> parents = manager.getDataTypesContaining(type);
		if (!parents.isEmpty()) {
			fail("type is still referenced by data types: " + paths(parents));
		}
		DataIterator iterator = listing.getDefinedData(true);
		while (iterator.hasNext()) {
			Data item = iterator.next();
			if (dataUsesType(item, path)) {
				fail("data item at " + item.getAddress() + " still references deleted type " + path);
			}
		}
	}

	private boolean dataUsesType(Data data, String path) {
		if (data == null || data.getDataType() == null) {
			return false;
		}
		if (path.equals(data.getDataType().getPathName())) {
			return true;
		}
		for (int i = 0; i < data.getNumComponents(); i++) {
			if (dataUsesType(data.getComponent(i), path)) {
				return true;
			}
		}
		return false;
	}

	private void assertUsesType(Data data, DataType expected, String what) {
		if (data == null) {
			fail(what + ": no data item found");
		}
		if (!expected.getPathName().equals(data.getDataType().getPathName())) {
			fail(what + ": expected type " + expected.getPathName() + " but got "
				+ data.getDataType().getPathName());
		}
	}

	private static String paths(Set<DataType> types) {
		StringBuilder builder = new StringBuilder();
		for (DataType type : types) {
			if (builder.length() > 0) {
				builder.append(", ");
			}
			builder.append(type.getPathName());
		}
		return builder.toString();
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
