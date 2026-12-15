// Headless regression test for disassemble_bytes semantics.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript DisassembleBytesRegressionTest.java
//
// Default operation is a read-only decode of the supplied bytes: it must not write memory, create
// code units, or create overlay blocks. patch=true explicitly writes and disassembles the bytes;
// unmapped addresses then get an overlay block and the response carries its qualified address.

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

public class DisassembleBytesRegressionTest extends GhidraScript {

	private static final long BLOCK_BASE = 0x71000000L;
	private static final long UNMAPPED = 0x72000000L;

	private Program program;
	private CoreToolService core;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		core = new CoreToolService(provider());

		ensureBlock();
		readOnlyOverExistingInstruction();
		readOnlyOverUndefinedGap();
		readOnlyAtUnmappedAddress();
		patchOverExistingInstruction();
		patchAtUnmappedAddress();

		println("REGRESSION PASSED: disassemble_bytes read-only default");
	}

	private void readOnlyOverExistingInstruction() throws Exception {
		byte[] original = { (byte) 0x90, (byte) 0xc3 };
		Address address = seedInstructions(0x100, original);
		byte[] before = readMemory(address, original.length);

		Map<?, ?> result = map(core.disassembleBytes(program, address.toString(),
			"b8 01 00 00 00 c3", 0, false));
		assertReadOnly(result, 2);
		assertInstructionBytes(result, 0, "b8");
		assertMemory(address, before);

		Instruction existing = program.getListing().getInstructionAt(address);
		if (existing == null || existing.getLength() != 1
				|| (existing.getBytes()[0] & 0xff) != 0x90) {
			fail("read-only disassembly changed the existing code unit at " + address);
		}
		if (program.getListing().getInstructionAt(address.addNoWrap(1)) == null) {
			fail("read-only disassembly removed the following instruction at " + address);
		}
		println("PASS: read-only decode left an existing instruction untouched");
	}

	private void readOnlyOverUndefinedGap() throws Exception {
		Address address = address(BLOCK_BASE + 0x200);
		if (program.getListing().getInstructionAt(address) != null
				|| program.getListing().getDefinedDataAt(address) != null) {
			fail("scratch gap at " + address + " is not undefined");
		}
		byte[] before = readMemory(address, 3);

		Map<?, ?> result = map(core.disassembleBytes(program, address.toString(),
			"90 90 c3", 0, false));
		assertReadOnly(result, 3);
		assertMemory(address, before);
		if (program.getListing().getInstructionAt(address) != null) {
			fail("read-only disassembly created an instruction in an undefined gap");
		}
		println("PASS: read-only decode over an undefined gap created no code units");
	}

	private void readOnlyAtUnmappedAddress() throws Exception {
		Address address = address(UNMAPPED);
		if (program.getMemory().getBlock(address) != null) {
			fail("test address " + address + " is unexpectedly mapped");
		}

		Map<?, ?> result = map(core.disassembleBytes(program, address.toString(),
			"90 c3", 0, false));
		assertReadOnly(result, 2);
		if (program.getMemory().getBlock(address) != null) {
			fail("read-only disassembly created a memory block at " + address);
		}
		if (program.getListing().getInstructionAt(address) != null) {
			fail("read-only disassembly created an instruction at an unmapped address");
		}
		println("PASS: read-only decode at an unmapped address created no overlay block");
	}

	private void patchOverExistingInstruction() throws Exception {
		Address address = seedInstructions(0x300, new byte[] { (byte) 0x90, (byte) 0xc3 });

		Map<?, ?> result = map(core.disassembleBytes(program, address.toString(),
			"cc c3", 0, true));
		assertPatched(result);
		assertMemory(address, new byte[] { (byte) 0xcc, (byte) 0xc3 });
		Instruction instruction = program.getListing().getInstructionAt(address);
		if (instruction == null || instruction.getLength() != 1) {
			fail("patch=true did not disassemble the replacement instruction at " + address);
		}
		if ((instruction.getBytes()[0] & 0xff) != 0xcc) {
			fail("patch=true left the old instruction bytes at " + address);
		}
		println("PASS: patch=true replaced an existing instruction without a conflict");
	}

	private void patchAtUnmappedAddress() throws Exception {
		Address address = address(UNMAPPED);
		Map<?, ?> result = map(core.disassembleBytes(program, address.toString(),
			"90 c3", 0, true));
		assertPatched(result);

		Object overlayName = result.get("overlay_block");
		if (overlayName == null) {
			fail("patch=true at an unmapped address did not report an overlay block: " + result);
		}
		MemoryBlock block = program.getMemory().getBlock(overlayName.toString());
		if (block == null || !block.isOverlay()) {
			fail("reported overlay block does not exist: " + overlayName);
		}
		String returned = String.valueOf(result.get("address"));
		if (!returned.equals(block.getStart().toString())) {
			fail("patch response address " + returned + " does not match overlay start "
				+ block.getStart());
		}
		Instruction instruction = program.getListing().getInstructionAt(block.getStart());
		if (instruction == null || instruction.getLength() != 1) {
			fail("patch=true did not disassemble into the overlay block");
		}
		println("PASS: patch=true at an unmapped address created a usable overlay block");
	}

	private Address seedInstructions(long offset, byte[] bytes) throws Exception {
		Address address = address(BLOCK_BASE + offset);
		int tx = program.startTransaction("Seed disassemble_bytes regression code");
		boolean commit = false;
		try {
			program.getMemory().setBytes(address, bytes);
			new DisassembleCommand(address, new AddressSet(address,
				address.addNoWrap(bytes.length - 1L)), false).applyTo(program, monitor);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
		return address;
	}

	private void ensureBlock() throws Exception {
		if (program.getMemory().getBlock("McpDisasmRegression") != null) {
			return;
		}
		int tx = program.startTransaction("Create disassemble_bytes regression block");
		boolean commit = false;
		try {
			program.getMemory().createInitializedBlock("McpDisasmRegression",
				address(BLOCK_BASE), 0x1000L, (byte) 0, monitor, false);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private Address address(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private void assertReadOnly(Map<?, ?> result, int expectedCount) {
		if (Boolean.TRUE.equals(result.get("patched"))) {
			fail("disassemble_bytes patched the program by default: " + result);
		}
		assertCount(result, expectedCount);
		if (!Boolean.TRUE.equals(result.get("complete"))) {
			fail("read-only decode was incomplete: " + result);
		}
	}

	private void assertPatched(Map<?, ?> result) {
		if (!Boolean.TRUE.equals(result.get("patched"))) {
			fail("expected patched=true in response: " + result);
		}
	}

	private void assertCount(Map<?, ?> result, int expected) {
		Object count = result.get("count");
		if (!(count instanceof Number number) || number.intValue() != expected) {
			fail("expected " + expected + " instructions but got " + count + ": " + result);
		}
	}

	private void assertInstructionBytes(Map<?, ?> result, int index, String expectedPrefix) {
		Object instructions = result.get("instructions");
		if (!(instructions instanceof List<?> list) || list.size() <= index) {
			fail("response does not contain instruction " + index + ": " + result);
			return;
		}
		Object row = list.get(index);
		if (!(row instanceof Map<?, ?> instruction)) {
			fail("instruction row " + index + " is not a map: " + row);
			return;
		}
		String bytes = String.valueOf(instruction.get("bytes"));
		if (!bytes.startsWith(expectedPrefix)) {
			fail("instruction " + index + " bytes are " + bytes + ", expected prefix "
				+ expectedPrefix);
		}
	}

	private void assertMemory(Address address, byte[] expected) throws Exception {
		byte[] actual = readMemory(address, expected.length);
		if (actual.length != expected.length) {
			fail("memory at " + address + " has length " + actual.length + " expected "
				+ expected.length);
		}
		for (int i = 0; i < expected.length; i++) {
			if (actual[i] != expected[i]) {
				fail("memory at " + address + "+" + i + " changed");
			}
		}
	}

	private byte[] readMemory(Address address, int length) throws Exception {
		byte[] bytes = new byte[length];
		int read = program.getMemory().getBytes(address, bytes);
		if (read != length) {
			fail("could not read " + length + " bytes at " + address + " (read " + read + ")");
		}
		return bytes;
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
