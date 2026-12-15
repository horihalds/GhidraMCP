// Headless regression test for apply_data_type replacement semantics.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript ApplyDataTypeRegressionTest.java
//
// The test seeds a large data item, replaces it with a smaller one, then replaces the smaller
// item with a large one again. It also checks replacement from the middle of a containing item
// and that clear_existing=false fails without destroying the original item.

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
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

public class ApplyDataTypeRegressionTest extends GhidraScript {

	private static final long BASE = 0x100000L;
	private static final int LARGE_SIZE = 64;
	private static final int SMALL_SIZE = 4;
	private static final long SCRATCH_SIZE = 0x200L;

	private Program program;
	private Listing listing;
	private Address base;
	private DataType largeType;
	private DataTypeToolService service;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		listing = program.getListing();
		base = program.getAddressFactory().getDefaultAddressSpace().getAddress(BASE);
		largeType = new ArrayDataType(ByteDataType.dataType, LARGE_SIZE, -1,
			program.getDataTypeManager());
		service = new DataTypeToolService(provider());

		replaceLargeWithSmall();
		replaceSmallWithLarge();
		replaceInsideContainingItem();
		failWithoutClearing();
		replaceElfHeaderIfAvailable();

		println("REGRESSION PASSED: apply_data_type replacement");
	}

	private void replaceLargeWithSmall() throws Exception {
		seedLargeItem(base);
		Object result = service.applyDataType(program, base.toString(), "int", true);
		assertResult(result, "int", SMALL_SIZE, LARGE_SIZE);
		assertDataAt(base, SMALL_SIZE, "small type applied over large item");
		if (listing.getDefinedDataContaining(base.add(SMALL_SIZE)) != null) {
			fail("large item was not fully cleared: data still present at "
				+ base.add(SMALL_SIZE));
		}
		println("PASS: large data item replaced by int");
	}

	private void replaceSmallWithLarge() throws Exception {
		Object result = service.applyDataType(program, base.toString(), "byte[" + LARGE_SIZE + "]",
			true);
		assertResult(result, null, LARGE_SIZE, SMALL_SIZE);
		Data data = listing.getDefinedDataAt(base);
		assertData(data, LARGE_SIZE, "large type applied over small item");
		Data covering = listing.getDefinedDataContaining(base.add(LARGE_SIZE - 1));
		if (covering == null || !covering.getMinAddress().equals(base)) {
			fail("large type does not cover the full range after replacement");
		}
		println("PASS: int replaced by byte[" + LARGE_SIZE + "]");
	}

	private void replaceInsideContainingItem() throws Exception {
		seedLargeItem(base);
		Address inner = base.add(16);
		Object result = service.applyDataType(program, inner.toString(), "int", true);
		assertResult(result, "int", SMALL_SIZE, LARGE_SIZE);
		assertDataAt(inner, SMALL_SIZE, "substitution inside a containing item");
		if (listing.getDefinedDataContaining(base) != null) {
			fail("containing item starting before the requested address was not cleared");
		}
		println("PASS: containing item cleared when applying inside it");
	}

	private void failWithoutClearing() throws Exception {
		seedLargeItem(base);
		try {
			service.applyDataType(program, base.toString(), "int", false);
			fail("clear_existing=false should fail over existing data");
		}
		catch (McpException expected) {
			if (expected.code() == null || expected.code().isEmpty()) {
				fail("expected a structured error code, got none");
			}
			println("PASS: clear_existing=false reported " + expected.code());
		}
		Data data = listing.getDefinedDataAt(base);
		assertData(data, LARGE_SIZE, "original data preserved after failed apply");
	}

	private void replaceElfHeaderIfAvailable() throws Exception {
		DataType elfHeader;
		try {
			elfHeader = ToolSupport.dataType(program, "Elf64_Ehdr");
		}
		catch (McpException e) {
			println("SKIP: Elf64_Ehdr is not available for this program");
			return;
		}
		int size = elfHeader.getLength();
		if (size <= 0) {
			println("SKIP: Elf64_Ehdr has no concrete size");
			return;
		}
		seedItem(base, elfHeader);
		Object result = service.applyDataType(program, base.toString(), "int", true);
		assertResult(result, "int", SMALL_SIZE, size);
		assertDataAt(base, SMALL_SIZE, "int applied over Elf64_Ehdr");

		result = service.applyDataType(program, base.toString(), "Elf64_Ehdr", true);
		assertResult(result, null, size, SMALL_SIZE);
		assertDataAt(base, size, "Elf64_Ehdr reapplied over int");
		println("PASS: Elf64_Ehdr replacement");
	}

	private void seedLargeItem(Address address) throws Exception {
		seedItem(address, largeType);
	}

	private void seedItem(Address address, DataType type) throws Exception {
		int tx = program.startTransaction("Seed apply_data_type regression data");
		boolean commit = false;
		try {
			Address scratchEnd = base.add(SCRATCH_SIZE - 1);
			listing.clearCodeUnits(base, scratchEnd, false);
			Data seeded = listing.createData(address, type);
			if (seeded == null) {
				throw new AssertionError("Could not seed data item at " + address);
			}
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void assertResult(Object result, String expectedName, int expectedSize,
			int expectedPreviousSize) {
		if (!(result instanceof Map<?, ?> map)) {
			fail("applyDataType did not return a map: " + result);
			return;
		}
		Object size = map.get("size");
		if (!(size instanceof Number number) || number.intValue() != expectedSize) {
			fail("expected result size " + expectedSize + " but got " + size);
		}
		if (expectedName != null) {
			Object name = map.get("type");
			if (name == null || !expectedName.equals(name.toString())) {
				fail("expected result type " + expectedName + " but got " + name);
			}
		}
		Object previousSize = map.get("previous_size");
		if (!(previousSize instanceof Number number)
				|| number.intValue() != expectedPreviousSize) {
			fail("expected previous_size " + expectedPreviousSize + " but got " + previousSize);
		}
		if (!Boolean.TRUE.equals(map.get("cleared"))) {
			fail("expected cleared=true in result");
		}
	}

	private void assertDataAt(Address address, int expectedSize, String what) {
		assertData(listing.getDefinedDataAt(address), expectedSize, what);
	}

	private void assertData(Data data, int expectedSize, String what) {
		if (data == null) {
			fail(what + ": no data item found");
			return;
		}
		if (data.getLength() != expectedSize) {
			fail(what + ": expected length " + expectedSize + " but got " + data.getLength()
				+ " (" + data.getDataType().getDisplayName() + ")");
		}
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
