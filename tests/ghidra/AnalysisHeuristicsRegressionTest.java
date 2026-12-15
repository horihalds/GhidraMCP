// Headless regression test for analysis false positives.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript AnalysisHeuristicsRegressionTest.java
//
// Covers:
//   - find_anti_analysis_techniques must not flag QVBoxLayout/QVMwareWidget via substrings,
//     while still flagging real VirtualBox/VMware identifiers.
//   - extract_iocs_with_context must classify URL, IPv4, Windows, and Unix paths before the
//     generic domain rule, so /lib64/ld-linux-x86-64.so.2 is a path rather than a domain.

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.AnalysisToolService;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.TerminatedStringDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;

public class AnalysisHeuristicsRegressionTest extends GhidraScript {

	private static final long BLOCK_BASE = 0x73000000L;

	private Program program;
	private AnalysisToolService service;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		service = new AnalysisToolService(provider());

		ensureBlock();
		antiAnalysisTokenBoundaries();
		iocClassificationOrder();

		println("REGRESSION PASSED: analysis false-positive heuristics");
	}

	private void antiAnalysisTokenBoundaries() throws Exception {
		seedString(0x100, "QVBoxLayout");
		seedString(0x200, "VBoxService");
		seedString(0x300, "QVMwareWidget");
		seedString(0x400, "VMwareTools");

		Map<?, ?> result = map(service.findAntiAnalysisTechniques(program, 0, 500));
		List<Map<?, ?>> rows = rows(result, "techniques");

		assertNotFlagged(rows, "QVBoxLayout");
		assertNotFlagged(rows, "QVMwareWidget");
		assertFlagged(rows, "VBoxService", "anti_vm");
		assertFlagged(rows, "VMwareTools", "anti_vm");

		println("PASS: anti-analysis uses token boundaries for VM identifiers");
	}

	private void iocClassificationOrder() throws Exception {
		String unix = "/lib64/ld-linux-x86-64.so.2";
		String url = "http://example.com/malware.bin";
		String ipv4 = "10.0.0.5";
		String windows = "C:\\Windows\\System32\\cmd.exe";
		String unc = "\\\\server\\share\\payload.dll";
		String domain = "example.org";

		seedString(0x500, unix);
		seedString(0x600, url);
		seedString(0x700, ipv4);
		seedString(0x800, windows);
		seedString(0x900, unc);
		seedString(0xA00, domain);

		Map<?, ?> result = map(service.extractIocs(program, 0, 500));
		List<Map<?, ?>> rows = rows(result, "iocs");

		assertIocType(rows, unix, "path");
		assertIocType(rows, url, "url");
		assertIocType(rows, ipv4, "ipv4");
		assertIocType(rows, windows, "path");
		assertIocType(rows, unc, "path");
		assertIocType(rows, domain, "domain");
		for (Map<?, ?> row : rows) {
			if ("ld-linux-x86-64.so".equals(row.get("ioc"))) {
				fail("Unix library path was still reduced to a domain-shaped IOC: " + row);
			}
		}

		println("PASS: IOC types classify paths before generic domains");
	}

	private void assertNotFlagged(List<Map<?, ?>> rows, String value) {
		for (Map<?, ?> row : rows) {
			if (value.equals(row.get("value"))) {
				fail("non-VM identifier '" + value + "' was flagged: " + row);
			}
		}
	}

	private void assertFlagged(List<Map<?, ?>> rows, String value, String technique) {
		for (Map<?, ?> row : rows) {
			if (value.equals(row.get("value"))) {
				if (!technique.equals(row.get("technique"))) {
					fail("identifier '" + value + "' has technique " + row.get("technique")
						+ " but expected " + technique);
				}
				return;
			}
		}
		fail("expected identifier '" + value + "' to be flagged as " + technique + "; rows=" + rows);
	}

	private void assertIocType(List<Map<?, ?>> rows, String ioc, String type) {
		for (Map<?, ?> row : rows) {
			if (ioc.equals(row.get("ioc"))) {
				if (!type.equals(row.get("type"))) {
					fail("IOC '" + ioc + "' has type " + row.get("type") + " but expected " + type);
				}
				return;
			}
		}
		fail("expected IOC '" + ioc + "' with type " + type + "; rows=" + rows);
	}

	private void seedString(long offset, String value) throws Exception {
		Address address = address(BLOCK_BASE + offset);
		byte[] bytes = (value + "\0").getBytes(StandardCharsets.US_ASCII);
		int tx = program.startTransaction("Seed analysis regression string");
		boolean commit = false;
		try {
			program.getListing().clearCodeUnits(address,
				address.addNoWrap(bytes.length - 1L), false);
			program.getMemory().setBytes(address, bytes);
			Data data = program.getListing().createData(address, TerminatedStringDataType.dataType);
			if (data == null) {
				throw new AssertionError("Could not create string data at " + address);
			}
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private void ensureBlock() throws Exception {
		if (program.getMemory().getBlock("McpAnalysisRegression") != null) {
			return;
		}
		int tx = program.startTransaction("Create analysis regression block");
		boolean commit = false;
		try {
			program.getMemory().createInitializedBlock("McpAnalysisRegression",
				address(BLOCK_BASE), 0x2000L, (byte) 0, monitor, false);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	private Address address(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private List<Map<?, ?>> rows(Map<?, ?> result, String key) {
		Object value = result.get(key);
		if (!(value instanceof List<?> list)) {
			fail("expected a " + key + " list in response: " + result);
			return null;
		}
		List<Map<?, ?>> rows = new ArrayList<>();
		for (Object item : list) {
			if (item instanceof Map<?, ?> row) {
				rows.add(row);
			}
		}
		return rows;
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
