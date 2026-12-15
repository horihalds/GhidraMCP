// Headless regression test for external location lookup.
//
// Run from RegressionSuiteTest (see tests/run_headless_regressions.sh):
//     -postScript RegressionSuiteTest.java
//
// Verifies that get_external_location finds unresolved external locations, whose
// ExternalLocation.getAddress() is null, by their EXTERNAL-space address
// (EXTERNAL:00000001), by symbol name, and by original imported name. Resolved locations
// must keep resolving through their program address, and list_program_items must expose the
// external-space address.

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.symbol.MemorySymbol;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Library;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class ExternalLocationRegressionTest extends GhidraScript {

	private static final String LIBRARY = "McpExtLocRegression";
	private static final String UNRESOLVED_NAME = "McpUnresolvedImport";
	private static final String ORIGINAL_NAME = "McpOriginalImportName";
	private static final String RESOLVED_NAME = "McpResolvedImport";

	private Program program;
	private CoreToolService core;
	private ExternalManager manager;

	@Override
	public void run() throws Exception {
		program = currentProgram;
		core = new CoreToolService(provider());
		manager = program.getExternalManager();

		cleanup();

		ExternalLocation unresolved = createUnresolved();
		ExternalLocation resolved = createResolved();

		lookupByExternalSpaceAddress(unresolved);
		lookupByName();
		lookupByOriginalImportName();
		lookupByLibrary();
		lookupResolvedByProgramAddress(resolved);
		listingExposesExternalSpaceAddress(unresolved);
		unknownAddressReturnsNothing();

		println("REGRESSION PASSED: external location lookup");
	}

	private ExternalLocation createUnresolved() throws Exception {
		manager.addExternalLibraryName(LIBRARY, SourceType.USER_DEFINED);
		ExternalLocation location =
			manager.addExtLocation(LIBRARY, UNRESOLVED_NAME, null, SourceType.IMPORTED);
		if (location == null) {
			fail("could not create an unresolved external location");
			return null;
		}
		if (location.getAddress() != null) {
			fail("expected an unresolved location with a null address, got " + location.getAddress());
		}
		Address external = location.getExternalSpaceAddress();
		if (external == null || !external.isExternalAddress()) {
			fail("unresolved location has no EXTERNAL-space address: " + external);
		}
		if (location.getSymbol() instanceof MemorySymbol symbol) {
			symbol.setExternalOriginalImportedName(ORIGINAL_NAME, true);
		}
		else {
			fail("external location symbol is not a memory symbol: " + location.getSymbol());
		}
		if (!ORIGINAL_NAME.equals(location.getOriginalImportedName())) {
			fail("could not set the original imported name: " + location.getOriginalImportedName());
		}
		println("PASS: created unresolved external location at " + external);
		return location;
	}

	private ExternalLocation createResolved() throws Exception {
		Address target = resolvedTarget();
		ExternalLocation location =
			manager.addExtLocation(LIBRARY, RESOLVED_NAME, target, SourceType.IMPORTED);
		if (location == null || location.getAddress() == null) {
			fail("could not create a resolved external location at " + target);
		}
		println("PASS: created resolved external location at " + target);
		return location;
	}

	private void lookupByExternalSpaceAddress(ExternalLocation unresolved) {
		String address = unresolved.getExternalSpaceAddress().toString();
		Map<?, ?> result = single("address", address);
		if (!UNRESOLVED_NAME.equals(result.get("name"))) {
			fail("address lookup returned the wrong location: " + result);
		}
		if (result.get("address") != null) {
			fail("unresolved location should report a null address: " + result);
		}
		if (!Boolean.FALSE.equals(result.get("resolved"))) {
			fail("unresolved location should report resolved=false: " + result);
		}
		if (!address.equals(result.get("external_space_address"))) {
			fail("response is missing external_space_address " + address + ": " + result);
		}
		if (!"EXTERNAL".equals(result.get("address_space"))) {
			fail("expected address_space EXTERNAL: " + result);
		}
		println("PASS: unresolved external location is found by " + address);
	}

	private void lookupByName() {
		Map<?, ?> result = single("name", UNRESOLVED_NAME);
		if (!UNRESOLVED_NAME.equals(result.get("name"))) {
			fail("name lookup returned the wrong location: " + result);
		}
		println("PASS: unresolved external location is found by name");
	}

	private void lookupByOriginalImportName() {
		Map<?, ?> result = single("name", ORIGINAL_NAME);
		if (!UNRESOLVED_NAME.equals(result.get("name"))) {
			fail("original imported name lookup returned the wrong location: " + result);
		}
		println("PASS: external location is found by original imported name");
	}

	private void lookupByLibrary() {
		Map<?, ?> result = map(core.getExternalLocation(program, null, null, LIBRARY));
		Object locations = result.get("locations");
		if (!(locations instanceof List<?> list)) {
			fail("library lookup returned no locations list: " + result);
			return;
		}
		boolean unresolvedFound = false;
		boolean resolvedFound = false;
		for (Object entry : list) {
			if (entry instanceof Map<?, ?> row) {
				unresolvedFound |= UNRESOLVED_NAME.equals(row.get("name"));
				resolvedFound |= RESOLVED_NAME.equals(row.get("name"));
			}
		}
		if (!unresolvedFound || !resolvedFound) {
			fail("library lookup did not return both locations: " + result);
		}
		println("PASS: library lookup includes resolved and unresolved locations");
	}

	private void lookupResolvedByProgramAddress(ExternalLocation resolved) {
		String address = resolved.getAddress().toString();
		Map<?, ?> result = single("address", address);
		if (!RESOLVED_NAME.equals(result.get("name"))) {
			fail("resolved address lookup returned the wrong location: " + result);
		}
		if (!Boolean.TRUE.equals(result.get("resolved"))) {
			fail("resolved location should report resolved=true: " + result);
		}
		if (!address.equals(result.get("address"))) {
			fail("resolved location should report its program address: " + result);
		}
		println("PASS: resolved external location is found by program address");
	}

	private void listingExposesExternalSpaceAddress(ExternalLocation unresolved) {
		Map<?, ?> result = map(core.listProgramItems(program, "external_locations", 0, 1000));
		Object items = result.get("items");
		if (!(items instanceof List<?> list)) {
			fail("external_locations listing returned no items list: " + result);
			return;
		}
		String expected = unresolved.getExternalSpaceAddress().toString();
		for (Object item : list) {
			if (item instanceof Map<?, ?> row && UNRESOLVED_NAME.equals(row.get("name"))) {
				if (!expected.equals(row.get("external_space_address"))) {
					fail("listing did not expose external_space_address " + expected + ": " + row);
				}
				if (!Boolean.FALSE.equals(row.get("resolved"))) {
					fail("listing should mark the unresolved location resolved=false: " + row);
				}
				println("PASS: external_locations listing exposes the external-space address");
				return;
			}
		}
		fail("external_locations listing did not include " + UNRESOLVED_NAME);
	}

	private void unknownAddressReturnsNothing() {
		Address target = externalSpace().getAddress(0x7ffffff0L);
		Map<?, ?> result = map(core.getExternalLocation(program, target.toString(), null, null));
		if (!Integer.valueOf(0).equals(result.get("count"))) {
			fail("unknown external address should return no locations: " + result);
		}
		println("PASS: unknown external address returns no locations");
	}

	private Map<?, ?> single(String parameter, String value) {
		Map<?, ?> result = map(parameter.equals("address")
				? core.getExternalLocation(program, value, null, null)
				: core.getExternalLocation(program, null, value, null));
		if (!Integer.valueOf(1).equals(result.get("count"))) {
			fail("expected exactly one location for " + parameter + "=" + value + ": " + result);
		}
		Object locations = result.get("locations");
		if (!(locations instanceof List<?> list) || list.size() != 1) {
			fail("expected a single locations entry: " + result);
			return null;
		}
		if (!(list.get(0) instanceof Map<?, ?> row)) {
			fail("expected a location map: " + list.get(0));
			return null;
		}
		return row;
	}

	private Address resolvedTarget() {
		Address imageBase = program.getImageBase();
		if (imageBase != null && imageBase.isLoadedMemoryAddress()) {
			return imageBase;
		}
		for (ghidra.program.model.mem.MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.isInitialized() && block.getStart().isLoadedMemoryAddress()) {
				return block.getStart();
			}
		}
		fail("program has no loaded memory address to use for a resolved location");
		return null;
	}

	private AddressSpace externalSpace() {
		SymbolIterator symbols = program.getSymbolTable().getExternalSymbols();
		while (symbols.hasNext()) {
			Address address = symbols.next().getAddress();
			if (address != null && address.isExternalAddress()) {
				return address.getAddressSpace();
			}
		}
		fail("program has no EXTERNAL address space");
		return null;
	}

	private void cleanup() {
		Library library = manager.getExternalLibrary(LIBRARY);
		if (library == null) {
			return;
		}
		java.util.List<Symbol> symbols = new java.util.ArrayList<>();
		SymbolIterator iterator = program.getSymbolTable().getSymbols(library);
		while (iterator.hasNext()) {
			symbols.add(iterator.next());
		}
		for (Symbol symbol : symbols) {
			symbol.delete();
		}
		manager.removeExternalLibrary(LIBRARY);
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
