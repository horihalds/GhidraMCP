package com.lauriewired.ghidramcp.core;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.util.PseudoInstruction;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.FunctionRenameOption;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.FunctionTagManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.RefTypeFactory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Reference-compatible core tools: metadata, listing, functions, xrefs, comments and symbols.
 */
public class CoreToolService {

	private static final int MAX_STRING_SCAN = 100_000;

	private final ProgramProvider provider;
	private final GhidraAnalysisService base;

	public CoreToolService(ProgramProvider provider) {
		this.provider = provider;
		this.base = new GhidraAnalysisService(provider::runWrite);
	}

	@FunctionalInterface
	private interface WriteAction<T> {
		T run() throws Exception;
	}

	private <T> T write(Program program, String name, WriteAction<T> action) {
		return provider.runWrite(() -> {
			int tx = program.startTransaction(name);
			boolean commit = false;
			try {
				T result = action.run();
				commit = true;
				return result;
			}
			catch (McpException e) {
				throw e;
			}
			catch (Exception e) {
				throw McpException.failed(name + " failed: " + e.getMessage(), e);
			}
			finally {
				program.endTransaction(tx, commit);
			}
		});
	}

	// ---------------------------------------------------------------------------------------
	// Metadata / orientation
	// ---------------------------------------------------------------------------------------

	public Object getMetadata(Program program) {
		return base.getProgramInfo(program);
	}

	public Object getAddressSpaces(Program program) {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("name", space.getName());
			row.put("type", spaceType(space));
			row.put("min_address", space.getMinAddress() != null ? space.getMinAddress().toString() : null);
			row.put("max_address", space.getMaxAddress() != null ? space.getMaxAddress().toString() : null);
			row.put("default", space.equals(program.getAddressFactory().getDefaultAddressSpace()));
			rows.add(row);
		}
		return Map.of("address_spaces", rows, "count", rows.size());
	}

	public Object getLanguageMetadata(Program program) {
		Language language = program.getLanguage();
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("language_id", language.getLanguageID().toString());
		map.put("processor", language.getProcessor().toString());
		map.put("endian", language.isBigEndian() ? "big" : "little");
		map.put("pointer_size", program.getDefaultPointerSize());
		map.put("compiler_spec", program.getCompilerSpec().getCompilerSpecID().toString());
		map.put("compiler", program.getCompilerSpec().getCompilerSpecDescription().getCompilerSpecName());
		List<Map<String, Object>> spaces = new ArrayList<>();
		for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
			spaces.add(ToolSupport.map("name", space.getName(), "type", spaceType(space)));
		}
		map.put("address_spaces", spaces);
		List<Map<String, Object>> registers = new ArrayList<>();
		for (Register register : language.getRegisters()) {
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("name", register.getName());
			row.put("bits", register.getBitLength());
			row.put("bytes", register.getMinimumByteSize());
			row.put("description", register.getDescription());
			row.put("parent", register.getParentRegister() != null
					? register.getParentRegister().getName() : null);
			registers.add(row);
		}
		map.put("registers", registers);
		return map;
	}

	public Object readMemory(Program program, String address, int length) {
		return base.readMemory(program, address, length);
	}

	public Object getUiCursor(Program program) {
		Address address = provider.getCurrentAddress();
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("address", address.toString());
		Function function = program.getFunctionManager().getFunctionContaining(address);
		map.put("function", ToolSupport.functionRef(function));
		map.put("label", ToolSupport.label(program, address));
		Data data = program.getListing().getDataContaining(address);
		map.put("data_type", data != null ? data.getDataType().getDisplayName() : null);
		return map;
	}

	public Object convertNumber(String value, String format) {
		String text = value == null ? "" : value.trim();
		if (text.isEmpty()) {
			throw McpException.missingParameter("value");
		}
		BigInteger number;
		try {
			if (text.startsWith("0x") || text.startsWith("0X")) {
				number = new BigInteger(text.substring(2), 16);
			}
			else if (text.startsWith("0b") || text.startsWith("0B")) {
				number = new BigInteger(text.substring(2), 2);
			}
			else if (text.length() > 1 && text.startsWith("'") && text.endsWith("'")) {
				number = BigInteger.valueOf(text.charAt(1));
			}
			else {
				number = new BigInteger(text);
			}
		}
		catch (Exception e) {
			throw McpException.invalidParameter("Could not parse number: " + value);
		}
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("input", value);
		map.put("hex", "0x" + number.toString(16));
		map.put("decimal", number.toString(10));
		map.put("binary", "0b" + number.toString(2));
		map.put("octal", "0" + number.toString(8));
		if (number.bitLength() <= 32) {
			long v = number.longValue();
			map.put("char", (v >= 0x20 && v < 0x7f) ? String.valueOf((char) v) : null);
		}
		return map;
	}

	// ---------------------------------------------------------------------------------------
	// Listing
	// ---------------------------------------------------------------------------------------

	public Object findFunctions(Program program, String namePattern, boolean regex, Integer minXrefs,
			Integer maxXrefs, String callingConvention, Boolean hasCustomName, Boolean isThunk,
			Boolean isExternal, String tagFilter, String sortBy, int offset, int limit) {
		Pattern pattern = null;
		if (regex && namePattern != null && !namePattern.isEmpty()) {
			try {
				pattern = Pattern.compile(namePattern);
			}
			catch (Exception e) {
				throw McpException.invalidParameter("Invalid regex: " + e.getMessage());
			}
		}
		FunctionTagManager tagManager = program.getFunctionManager().getFunctionTagManager();
		Set<String> wantedTags = new LinkedHashSet<>(ToolSupport.csv(tagFilter));
		for (String tag : wantedTags) {
			if (tagManager.getFunctionTag(tag) == null) {
				throw McpException.notFound("Tag not found: " + tag);
			}
		}
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			String name = function.getName();
			if (namePattern != null && !namePattern.isEmpty()) {
				boolean hit = regex ? pattern.matcher(name).find() : name.contains(namePattern);
				if (!hit) {
					continue;
				}
			}
			if (callingConvention != null && !callingConvention.isEmpty()
					&& !callingConvention.equalsIgnoreCase(function.getCallingConventionName())) {
				continue;
			}
			if (hasCustomName != null && hasCustomName == ToolSupport.isAutoName(name)) {
				continue;
			}
			if (isExternal != null && function.isExternal() != isExternal) {
				continue;
			}
			boolean thunk = "thunk".equals(classify(function, program));
			if (isThunk != null && thunk != isThunk) {
				continue;
			}
			if (!wantedTags.isEmpty()) {
				boolean found = false;
				for (FunctionTag tag : function.getTags()) {
					if (wantedTags.contains(tag.getName())) {
						found = true;
						break;
					}
				}
				if (!found) {
					continue;
				}
			}
			int xrefs = function.getSymbol() != null ? function.getSymbol().getReferenceCount() : 0;
			if (minXrefs != null && xrefs < minXrefs) {
				continue;
			}
			if (maxXrefs != null && xrefs > maxXrefs) {
				continue;
			}
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("name", name);
			row.put("address", function.getEntryPoint().toString());
			row.put("xref_count", xrefs);
			row.put("calling_convention", function.getCallingConventionName());
			row.put("is_external", function.isExternal());
			row.put("is_thunk", thunk);
			row.put("is_custom_name", !ToolSupport.isAutoName(name));
			List<String> tags = new ArrayList<>();
			for (FunctionTag tag : function.getTags()) {
				tags.add(tag.getName());
			}
			tags.sort(String::compareTo);
			row.put("tags", tags);
			rows.add(row);
		}
		if ("name".equalsIgnoreCase(sortBy)) {
			rows.sort(Comparator.comparing(row -> String.valueOf(row.get("name"))));
		}
		else if ("xref_count".equalsIgnoreCase(sortBy)) {
			rows.sort((a, b) -> Integer.compare((Integer) b.get("xref_count"), (Integer) a.get("xref_count")));
		}
		else if ("xrefs".equalsIgnoreCase(sortBy)) {
			rows.sort((a, b) -> Integer.compare((Integer) b.get("xref_count"), (Integer) a.get("xref_count")));
		}
		else {
			rows.sort(Comparator.comparing(row -> String.valueOf(row.get("address"))));
		}
		return ToolSupport.paged("functions", rows, offset, limit);
	}

	public Object getFunctionCount(Program program) {
		// "count" means functions defined in the program's memory, matching get_metadata and
		// list_program_items(kind="methods"). External/import functions are reported separately.
		int internal = 0;
		var functions = program.getFunctionManager().getFunctions(true);
		while (functions.hasNext()) {
			functions.next();
			internal++;
		}
		int external = 0;
		var externalFunctions = program.getFunctionManager().getExternalFunctions();
		while (externalFunctions.hasNext()) {
			externalFunctions.next();
			external++;
		}
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("count", internal);
		result.put("function_count", internal);
		result.put("external_function_count", external);
		result.put("total_function_count", internal + external);
		return result;
	}

	public Object listProgramItems(Program program, String kind, int offset, int limit) {
		if (kind == null || kind.isBlank()) {
			throw McpException.missingParameter("kind");
		}
		String normalized = kind.trim().toLowerCase(Locale.ROOT);
		List<Object> rows = new ArrayList<>();
		switch (normalized) {
			case "methods" -> {
				for (Function function : program.getFunctionManager().getFunctions(true)) {
					rows.add(function.getName());
				}
			}
			case "classes", "namespaces" -> {
				Set<String> names = new java.util.TreeSet<>();
				SymbolIterator symbols = program.getSymbolTable().getAllSymbols(true);
				while (symbols.hasNext()) {
					Symbol symbol = symbols.next();
					Namespace namespace = symbol.getParentNamespace();
					if (namespace != null && !namespace.isGlobal()) {
						names.add(namespace.getName(true));
					}
				}
				rows.addAll(names);
			}
			case "imports" -> {
				for (Symbol symbol : program.getSymbolTable().getExternalSymbols()) {
					rows.add(ToolSupport.map("name", symbol.getName(), "address", symbol.getAddress().toString()));
				}
			}
			case "exports" -> {
				SymbolIterator symbols = program.getSymbolTable().getAllSymbols(true);
				while (symbols.hasNext()) {
					Symbol symbol = symbols.next();
					if (symbol.isExternalEntryPoint()) {
						rows.add(ToolSupport.map("name", symbol.getName(),
							"address", symbol.getAddress().toString()));
					}
				}
			}
			case "segments" -> {
				for (MemoryBlock block : program.getMemory().getBlocks()) {
					rows.add(ToolSupport.map("name", block.getName(),
						"start", block.getStart().toString(), "end", block.getEnd().toString(),
						"qualified_start", ToolSupport.qualifiedAddress(block.getStart()),
						"qualified_end", ToolSupport.qualifiedAddress(block.getEnd()),
						"address_space", block.getStart().getAddressSpace().getName(),
						"size", block.getSize(), "readable", block.isRead(),
						"writable", block.isWrite(), "executable", block.isExecute(),
						"initialized", block.isInitialized(), "overlay", block.isOverlay()));
				}
			}
			case "data_items" -> {
				DataIterator data = program.getListing().getDefinedData(true);
				while (data.hasNext()) {
					Data item = data.next();
					String label = item.getLabel();
					if (label == null || label.isEmpty()) {
						label = "DAT_" + item.getAddress();
					}
					rows.add(ToolSupport.map("address", item.getAddress().toString(),
						"label", label, "type", item.getDataType().getDisplayName(),
						"size", item.getLength(),
						"block", program.getMemory().getBlock(item.getAddress()) != null
								? program.getMemory().getBlock(item.getAddress()).getName() : null));
				}
			}
			case "external_locations" -> {
				ExternalManager manager = program.getExternalManager();
				for (String library : manager.getExternalLibraryNames()) {
					var locations = manager.getExternalLocations(library);
					while (locations.hasNext()) {
						ExternalLocation location = locations.next();
						rows.add(ToolSupport.map("name", location.getLabel(),
							"library", library,
							"address", ToolSupport.str(location.getAddress()),
							"external_space_address", ToolSupport.str(location.getExternalSpaceAddress()),
							"resolved", location.getAddress() != null,
							"original_imported_name", location.getOriginalImportedName()));
					}
				}
			}
			default -> throw McpException.invalidParameter(
				"Unknown kind '" + kind + "'. Valid: classes, methods, namespaces, imports, exports, "
					+ "segments, data_items, external_locations");
		}
		Map<String, Object> map = ToolSupport.paged("items", rows, offset, limit);
		map.put("kind", normalized);
		map.put("count", rows.size());
		return map;
	}

	public Object listStrings(Program program, String filter, int minLength, int offset, int limit) {
		String needle = filter == null || filter.isEmpty() ? null : filter.toLowerCase(Locale.ROOT);
		List<Map<String, Object>> rows = new ArrayList<>();
		DataIterator data = program.getListing().getDefinedData(true);
		int scanned = 0;
		boolean truncated = false;
		while (data.hasNext()) {
			if (scanned >= MAX_STRING_SCAN) {
				truncated = true;
				break;
			}
			Data item = data.next();
			scanned++;
			if (!isStringType(item.getDataType())) {
				continue;
			}
			String value = item.getValue() != null ? item.getValue().toString() : "";
			if (value.length() < Math.max(1, minLength)) {
				continue;
			}
			if (needle != null && !value.toLowerCase(Locale.ROOT).contains(needle)) {
				continue;
			}
			rows.add(ToolSupport.map("address", item.getAddress().toString(), "value", value,
				"type", item.getDataType().getDisplayName(), "length", item.getLength()));
		}
		return withScanInfo(ToolSupport.paged("strings", rows, offset, limit), scanned, truncated);
	}

	public Object searchStrings(Program program, String pattern, boolean regex, int offset, int limit) {
		if (pattern == null || pattern.isEmpty()) {
			throw McpException.missingParameter("pattern");
		}
		Pattern compiled;
		try {
			compiled = Pattern.compile(regex ? pattern : Pattern.quote(pattern),
				Pattern.CASE_INSENSITIVE);
		}
		catch (Exception e) {
			throw McpException.invalidParameter("Invalid regex: " + e.getMessage());
		}
		List<Map<String, Object>> rows = new ArrayList<>();
		DataIterator data = program.getListing().getDefinedData(true);
		int scanned = 0;
		boolean truncated = false;
		while (data.hasNext()) {
			if (scanned >= MAX_STRING_SCAN) {
				truncated = true;
				break;
			}
			Data item = data.next();
			scanned++;
			if (!isStringType(item.getDataType())) {
				continue;
			}
			String value = item.getValue() != null ? item.getValue().toString() : "";
			if (compiled.matcher(value).find()) {
				rows.add(ToolSupport.map("address", item.getAddress().toString(), "value", value,
					"type", item.getDataType().getDisplayName(), "length", item.getLength()));
			}
		}
		return withScanInfo(ToolSupport.paged("strings", rows, offset, limit), scanned, truncated);
	}

	private static Map<String, Object> withScanInfo(Map<String, Object> result, int scanned,
			boolean truncated) {
		result.put("scanned", scanned);
		result.put("scan_limit", MAX_STRING_SCAN);
		result.put("truncated", truncated);
		return result;
	}

	public Object listGlobals(Program program, String filter, String typeFilter, int minXrefs,
			int offset, int limit) {
		String needle = filter == null || filter.isEmpty() ? null : filter.toLowerCase(Locale.ROOT);
		String mode = typeFilter == null || typeFilter.isEmpty() ? "all" : typeFilter.toLowerCase(Locale.ROOT);
		List<Map<String, Object>> rows = new ArrayList<>();
		SymbolIterator symbols = program.getSymbolTable().getAllSymbols(true);
		Set<String> seen = new LinkedHashSet<>();
		while (symbols.hasNext()) {
			Symbol symbol = symbols.next();
			Address address = symbol.getAddress();
			if (address == null || !address.isMemoryAddress() || address.isExternalAddress()) {
				continue;
			}
			if (program.getFunctionManager().getFunctionAt(address) != null) {
				continue;
			}
			Data data = program.getListing().getDefinedDataAt(address);
			if (data == null && "defined".equals(mode)) {
				continue;
			}
			if (data != null && "undefined".equals(mode)) {
				continue;
			}
			int xrefs = symbol.getReferenceCount();
			if (data == null && xrefs < Math.max(1, minXrefs)) {
				continue;
			}
			String name = symbol.getName();
			if (needle != null && !name.toLowerCase(Locale.ROOT).contains(needle)) {
				continue;
			}
			if (!seen.add(address.toString())) {
				continue;
			}
			rows.add(ToolSupport.map("name", name, "address", address.toString(),
				"type", data != null ? data.getDataType().getDisplayName() : "undefined",
				"size", data != null ? data.getLength() : 0,
				"xref_count", xrefs));
		}
		return ToolSupport.paged("globals", rows, offset, limit);
	}

	public Object listDataItemsByXrefs(Program program, int minXrefs, int offset, int limit) {
		List<Map<String, Object>> rows = new ArrayList<>();
		DataIterator data = program.getListing().getDefinedData(true);
		while (data.hasNext()) {
			Data item = data.next();
			int xrefs = program.getReferenceManager().getReferencesTo(item.getAddress()).hasNext()
					? countRefs(program, item.getAddress()) : 0;
			rows.add(ToolSupport.map("address", item.getAddress().toString(),
				"label", item.getLabel() != null ? item.getLabel() : "DAT_" + item.getAddress(),
				"type", item.getDataType().getDisplayName(), "size", item.getLength(),
				"xref_count", xrefs));
		}
		rows.sort((a, b) -> Integer.compare((Integer) b.get("xref_count"), (Integer) a.get("xref_count")));
		int threshold = Math.max(0, minXrefs);
		if (threshold > 0) {
			rows.removeIf(row -> (Integer) row.get("xref_count") < threshold);
		}
		return ToolSupport.paged("data_items", rows, offset, limit);
	}

	public Object getEntryPoints(Program program) {
		List<Map<String, Object>> rows = new ArrayList<>();
		var iterator = program.getSymbolTable().getExternalEntryPointIterator();
		while (iterator.hasNext()) {
			Address address = iterator.next();
			Function function = program.getFunctionManager().getFunctionAt(address);
			rows.add(ToolSupport.map("address", address.toString(),
				"name", function != null ? function.getName(true) : ToolSupport.label(program, address),
				"function", ToolSupport.functionRef(function)));
		}
		if (rows.isEmpty()) {
			for (Function function : program.getFunctionManager().getFunctions(true)) {
				if (function.isExternal()) {
					continue;
				}
				if (function.getEntryPoint().equals(program.getImageBase())) {
					rows.add(ToolSupport.map("address", function.getEntryPoint().toString(),
						"name", function.getName(true), "function", ToolSupport.functionRef(function)));
				}
			}
		}
		return Map.of("entry_points", rows, "count", rows.size());
	}

	public Object listCallingConventions(Program program) {
		List<String> names = new ArrayList<>();
		PrototypeModel[] models = program.getCompilerSpec().getCallingConventions();
		if (models != null) {
			for (PrototypeModel model : models) {
				names.add(model.getName());
			}
		}
		names.sort(String::compareTo);
		return ToolSupport.map("calling_conventions", names, "default",
			program.getCompilerSpec().getDefaultCallingConvention() != null
					? program.getCompilerSpec().getDefaultCallingConvention().getName() : null);
	}

	public Object getExternalLocation(Program program, String address, String name, String library) {
		boolean byAddress = address != null && !address.isBlank();
		boolean byName = name != null && !name.isBlank();
		boolean byLibrary = library != null && !library.isBlank();
		List<ExternalLocation> all = allExternalLocations(program);
		List<Map<String, Object>> rows = new ArrayList<>();
		Set<String> seen = new LinkedHashSet<>();

		if (byAddress) {
			Address target = ToolSupport.address(program, address);
			// The manager's address index only matches resolved locations: it compares the
			// requested address against ExternalLocation.getAddress(), which is null for an
			// unresolved import. Fall back to the EXTERNAL-space address (EXTERNAL:00000001)
			// so unresolved locations remain queryable.
			for (ExternalLocation location : all) {
				if (matchesAddress(target, location)) {
					addExternalLocation(rows, seen, location);
				}
			}
		}
		if (!byName && byLibrary) {
			for (ExternalLocation location : all) {
				if (library.equalsIgnoreCase(location.getLibraryName())) {
					addExternalLocation(rows, seen, location);
				}
			}
		}
		if (byName) {
			for (ExternalLocation location : all) {
				if (matchesName(name, location) && matchesLibrary(library, location)) {
					addExternalLocation(rows, seen, location);
				}
			}
			if (rows.isEmpty()) {
				// Preserve the historical partial-name fallback for callers that pass a
				// fragment of the symbol name.
				for (ExternalLocation location : all) {
					String label = location.getLabel();
					if (label != null && label.contains(name) && matchesLibrary(library, location)) {
						addExternalLocation(rows, seen, location);
					}
				}
			}
		}
		return Map.of("locations", rows, "count", rows.size());
	}

	private List<ExternalLocation> allExternalLocations(Program program) {
		ExternalManager manager = program.getExternalManager();
		List<ExternalLocation> locations = new ArrayList<>();
		SymbolIterator symbols = program.getSymbolTable().getExternalSymbols();
		while (symbols.hasNext()) {
			ExternalLocation location = manager.getExternalLocation(symbols.next());
			if (location != null) {
				locations.add(location);
			}
		}
		return locations;
	}

	private boolean matchesAddress(Address target, ExternalLocation location) {
		return target.equals(location.getAddress()) || target.equals(location.getExternalSpaceAddress());
	}

	private boolean matchesName(String wanted, ExternalLocation location) {
		return wanted.equals(location.getLabel()) || wanted.equals(location.getOriginalImportedName());
	}

	private boolean matchesLibrary(String library, ExternalLocation location) {
		return library == null || library.isBlank() || library.equalsIgnoreCase(location.getLibraryName());
	}

	private void addExternalLocation(List<Map<String, Object>> rows, Set<String> seen,
			ExternalLocation location) {
		Address external = location.getExternalSpaceAddress();
		String key = external != null ? external.toString()
				: location.getLibraryName() + "::" + location.getLabel();
		if (seen.add(key)) {
			rows.add(externalLocation(location));
		}
	}

	private Map<String, Object> externalLocation(ExternalLocation location) {
		Address resolved = location.getAddress();
		Address external = location.getExternalSpaceAddress();
		return ToolSupport.map("name", location.getLabel(),
			"library", location.getLibraryName(),
			"address", ToolSupport.str(resolved),
			"external_space_address", ToolSupport.str(external),
			"address_space", ToolSupport.spaceName(external),
			"resolved", resolved != null,
			"original_imported_name", location.getOriginalImportedName(),
			"is_function", location.isFunction(),
			"type", location.getDataType() != null ? location.getDataType().getDisplayName() : null);
	}

	// ---------------------------------------------------------------------------------------
	// Functions
	// ---------------------------------------------------------------------------------------

	public Object getFunctions(Program program, String function, String functions, String fields,
			boolean includeCallContext) {
		Set<String> wanted = new LinkedHashSet<>(ToolSupport.csv(fields));
		boolean all = wanted.isEmpty();
		if (functions != null && !functions.isBlank()) {
			Map<String, Object> result = new LinkedHashMap<>();
			for (String ref : ToolSupport.csv(functions)) {
				result.put(ref, functionBundle(program, ToolSupport.function(program, ref), wanted, all,
					includeCallContext));
			}
			return Map.of("functions", result, "count", result.size());
		}
		if (function == null || function.isBlank()) {
			throw McpException.missingParameter("function");
		}
		return functionBundle(program, ToolSupport.function(program, function), wanted, all,
			includeCallContext);
	}

	private Map<String, Object> functionBundle(Program program, Function f, Set<String> fields,
			boolean all, boolean includeCallContext) {
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("name", f.getName(true));
		out.put("address", f.getEntryPoint().toString());
		if (all || fields.contains("signature")) {
			out.put("signature", f.getSignature().getPrototypeString());
		}
		if (all || fields.contains("classification")) {
			out.put("classification", classify(f, program));
		}
		if (all || fields.contains("return_type")) {
			out.put("return_type", f.getReturnType() != null ? f.getReturnType().getDisplayName() : null);
		}
		if (all || fields.contains("entry_point")) {
			out.put("entry_point", f.getEntryPoint().toString());
		}
		if (all || fields.contains("body_start")) {
			out.put("body_start", f.getBody().getMinAddress().toString());
		}
		if (all || fields.contains("body_end")) {
			out.put("body_end", f.getBody().getMaxAddress().toString());
		}
		if (all || fields.contains("parameters")) {
			List<Map<String, Object>> parameters = new ArrayList<>();
			for (Parameter parameter : f.getParameters()) {
				parameters.add(ToolSupport.map("name", parameter.getName(),
					"type", parameter.getDataType().getDisplayName(),
					"storage", parameter.getVariableStorage().toString(),
					"is_auto", parameter.isAutoParameter()));
			}
			out.put("parameters", parameters);
		}
		if (all || fields.contains("locals")) {
			List<Map<String, Object>> locals = new ArrayList<>();
			for (Variable variable : f.getLocalVariables()) {
				locals.add(ToolSupport.map("name", variable.getName(),
					"type", variable.getDataType().getDisplayName(),
					"storage", variable.getVariableStorage().toString()));
			}
			out.put("locals", locals);
		}
		if (all || fields.contains("decompiled_code")) {
			out.put("decompiled_code", ToolSupport.decompile(program, f, TaskMonitor.DUMMY));
			out.put("language_id", ToolSupport.languageId(program));
		}
		if (all || fields.contains("plate_comment")) {
			out.put("plate_comment", program.getListing().getComment(CommentType.PLATE, f.getEntryPoint()));
		}
		if (all || fields.contains("comments")) {
			out.put("comments", commentsIn(program, f));
		}
		if (all || fields.contains("labels")) {
			List<Map<String, Object>> labels = new ArrayList<>();
			SymbolIterator symbols = program.getSymbolTable().getAllSymbols(true);
			while (symbols.hasNext()) {
				Symbol symbol = symbols.next();
				if (!symbol.isExternal() && f.getBody().contains(symbol.getAddress())) {
					labels.add(ToolSupport.map("name", symbol.getName(true),
						"address", symbol.getAddress().toString(),
						"type", symbol.getSymbolType().toString()));
				}
			}
			out.put("labels", labels);
		}
		if (all || fields.contains("tags")) {
			List<String> tags = new ArrayList<>();
			for (FunctionTag tag : f.getTags()) {
				tags.add(tag.getName());
			}
			tags.sort(String::compareTo);
			out.put("tags", tags);
		}
		if (all || fields.contains("callers")) {
			out.put("callers", callers(program, f, includeCallContext));
		}
		if (all || fields.contains("callees")) {
			out.put("callees", callees(program, f));
		}
		if (all || fields.contains("xrefs")) {
			out.put("xrefs", ToolSupport.xrefsTo(program, f.getEntryPoint(), 0, 500));
		}
		if (all || fields.contains("disassembly")) {
			List<Map<String, Object>> instructions = new ArrayList<>();
			InstructionIterator iterator = program.getListing().getInstructions(f.getBody(), true);
			while (iterator.hasNext()) {
				instructions.add(ToolSupport.instruction(program, iterator.next()));
			}
			out.put("disassembly", instructions);
		}
		return out;
	}

	private List<Map<String, Object>> callers(Program program, Function f, boolean includeCallContext) {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Reference reference : program.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
			RefType type = reference.getReferenceType();
			if (!type.isCall()) {
				continue;
			}
			Function caller = program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("call_site", reference.getFromAddress().toString());
			row.put("caller", ToolSupport.functionRef(caller));
			row.put("type", type.getName());
			row.put("direct", !type.isComputed());
			rows.add(row);
		}
		return rows;
	}

	private List<Map<String, Object>> callees(Program program, Function f) {
		List<Map<String, Object>> rows = new ArrayList<>();
		InstructionIterator iterator = program.getListing().getInstructions(f.getBody(), true);
		while (iterator.hasNext()) {
			Instruction instruction = iterator.next();
			FlowType flow = instruction.getFlowType();
			if (!flow.isCall()) {
				continue;
			}
			boolean found = false;
			for (Reference reference : instruction.getReferencesFrom()) {
				if (!reference.getReferenceType().isCall()) {
					continue;
				}
				found = true;
				Address target = reference.getToAddress();
				Function callee = program.getFunctionManager().getFunctionAt(target);
				rows.add(ToolSupport.map("call_site", instruction.getAddress().toString(),
					"target", target.toString(),
					"name", callee != null ? callee.getName(true) : ToolSupport.label(program, target),
					"type", reference.getReferenceType().getName(),
					"direct", !reference.getReferenceType().isComputed(),
					"external", reference.isExternalReference() ||
						(callee != null && callee.isExternal())));
			}
			if (!found) {
				rows.add(ToolSupport.map("call_site", instruction.getAddress().toString(),
					"target", null, "name", null, "type", flow.getName(), "direct", false,
					"external", false));
			}
		}
		return rows;
	}

	public Object disassembleFunction(Program program, String address, int offset, int limit) {
		return base.disassemble(program, address, offset, limit);
	}

	public Object disassembleBytes(Program program, String address, String bytesHex, int count,
			boolean patch) {
		Address start = ToolSupport.address(program, address);
		byte[] bytes = parseBytes(bytesHex, count);
		if (bytes.length == 0) {
			throw McpException.invalidParameter("bytes must contain at least one byte");
		}
		if (!patch) {
			return disassembleTransient(program, start, bytes);
		}
		// Validate the target range before opening a transaction.
		Address end = addOrFail(start, bytes.length - 1L, bytes);
		return write(program, "Patch and disassemble bytes",
			() -> patchAndDisassemble(program, start, end, bytes));
	}

	/** Decodes the supplied bytes without writing memory or creating code units. */
	private Object disassembleTransient(Program program, Address start, byte[] bytes) {
		List<Map<String, Object>> rows = new ArrayList<>();
		int offset = 0;
		String stop = null;
		while (offset < bytes.length) {
			Address address;
			try {
				address = start.addNoWrap(offset);
			}
			catch (AddressOverflowException e) {
				stop = "address overflow";
				break;
			}
			PseudoDisassemblerContext context =
				new PseudoDisassemblerContext(program.getProgramContext());
			Address decodeAddress =
				PseudoDisassembler.setTargetContextForDisassembly(context, address);
			try {
				context.flowStart(decodeAddress);
				// Parse directly from the supplied bytes so the target does not need to be in
				// mapped or executable memory.
				byte[] slice = Arrays.copyOfRange(bytes, offset, bytes.length);
				ByteMemBufferImpl buffer = new ByteMemBufferImpl(decodeAddress, slice,
					program.getLanguage().isBigEndian());
				InstructionPrototype prototype =
					program.getLanguage().parse(buffer, context, false);
				PseudoInstruction instruction = new PseudoInstruction(program, decodeAddress,
					prototype, buffer, context);
				rows.add(pseudoInstructionInfo(instruction));
				int length = instruction.getLength();
				if (length <= 0) {
					stop = "zero-length instruction";
					break;
				}
				offset += length;
			}
			catch (InsufficientBytesException e) {
				stop = "insufficient bytes";
				break;
			}
			catch (UnknownInstructionException e) {
				stop = "unknown instruction";
				break;
			}
			catch (AddressOverflowException e) {
				stop = "address overflow";
				break;
			}
			finally {
				context.flowEnd(decodeAddress);
			}
		}
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("address", start.toString());
		result.put("patched", false);
		result.put("count", rows.size());
		result.put("instructions", rows);
		result.put("bytes_consumed", offset);
		result.put("bytes_total", bytes.length);
		result.put("complete", offset == bytes.length);
		if (stop != null) {
			result.put("stop_reason", stop);
		}
		try {
			result.put("next_address", start.addNoWrap(offset).toString());
		}
		catch (AddressOverflowException e) {
			result.put("next_address", null);
		}
		return result;
	}

	/** Writes the supplied bytes and disassembles them in place. Destructive by design. */
	private Object patchAndDisassemble(Program program, Address start, Address end, byte[] bytes)
			throws Exception {
		MemoryBlock block = program.getMemory().getBlock(start);
		Address target = start;
		String overlayBlock = null;
		if (block == null || !block.isInitialized()) {
			// An overlay keeps the caller's address while avoiding changes to the loaded image.
			String name = uniqueBlockName(program, "mcp_bytes_" + start);
			MemoryBlock created = program.getMemory().createInitializedBlock(name, start,
				new ByteArrayInputStream(bytes), bytes.length, TaskMonitor.DUMMY, true);
			if (created == null) {
				throw McpException.failed("Could not create overlay block for " + start);
			}
			created.setExecute(true);
			target = created.getStart();
			overlayBlock = created.getName();
		}
		else {
			// Existing instructions block the memory write, so clear them before patching.
			program.getListing().clearCodeUnits(start, end, false);
			program.getMemory().setBytes(start, bytes);
		}
		Address targetEnd = addOrFail(target, bytes.length - 1L, bytes);
		DisassembleCommand command = new DisassembleCommand(target,
			new AddressSet(target, targetEnd), true);
		command.applyTo(program, TaskMonitor.DUMMY);

		List<Map<String, Object>> rows = new ArrayList<>();
		int consumed = 0;
		InstructionIterator iterator = program.getListing().getInstructions(
			new AddressSet(target, targetEnd), true);
		while (iterator.hasNext()) {
			Instruction instruction = iterator.next();
			Map<String, Object> row = ToolSupport.instruction(program, instruction);
			row.put("length", instruction.getLength());
			rows.add(row);
			consumed += instruction.getLength();
		}
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("address", target.toString());
		result.put("patched", true);
		if (overlayBlock != null) {
			result.put("overlay_block", overlayBlock);
		}
		result.put("count", rows.size());
		result.put("instructions", rows);
		result.put("bytes_written", bytes.length);
		result.put("complete", consumed == bytes.length);
		if (consumed < bytes.length) {
			result.put("stop_reason", "undecodable trailing bytes");
		}
		return result;
	}

	private static Map<String, Object> pseudoInstructionInfo(PseudoInstruction instruction) {
		Map<String, Object> row = new LinkedHashMap<>();
		row.put("address", instruction.getAddress().toString());
		row.put("bytes", ToolSupport.hexBytes(instruction));
		row.put("length", instruction.getLength());
		row.put("instruction", instruction.toString());
		return row;
	}

	private static Address addOrFail(Address start, long offset, byte[] bytes) {
		try {
			return start.addNoWrap(offset);
		}
		catch (AddressOverflowException e) {
			throw McpException.invalidParameter(
				"Bytes of length " + bytes.length + " extend beyond the address space at " + start);
		}
	}

	private static String uniqueBlockName(Program program, String base) {
		String name = base;
		int suffix = 1;
		while (program.getMemory().getBlock(name) != null) {
			name = base + "_" + suffix++;
		}
		return name;
	}

	public Object forceDecompile(Program program, String address) {
		return base.decompileByAddress(program, address, TaskMonitor.DUMMY);
	}

	public Object renameFunction(Program program, String function, String newName) {
		Function target = ToolSupport.function(program, function);
		ToolSupport.require(newName, "new_name");
		// Refuse a duplicate function name before opening a transaction.
		if (!newName.equals(target.getName())) {
			for (Symbol duplicate : program.getSymbolTable().getSymbols(newName,
				target.getParentNamespace())) {
				throw McpException.conflict("A symbol named '" + newName + "' already exists in "
					+ target.getParentNamespace().getName(true));
			}
		}
		return write(program, "Rename function", () -> {
			String old = target.getName();
			target.setName(newName, SourceType.USER_DEFINED);
			return ToolSupport.map("address", target.getEntryPoint().toString(),
				"old_name", old, "new_name", target.getName());
		});
	}

	public Object renameVariables(Program program, String function, String variablesJson,
			String oldName, String newName) {
		Function target = ToolSupport.function(program, function);
		List<Map<String, String>> changes = new ArrayList<>();
		if (variablesJson != null && !variablesJson.isBlank()) {
			JsonElement parsed = JsonParser.parseString(variablesJson);
			if (!parsed.isJsonArray()) {
				throw McpException.invalidParameter("variables must be a JSON array");
			}
			for (JsonElement element : parsed.getAsJsonArray()) {
				JsonObject object = element.getAsJsonObject();
				Map<String, String> change = new LinkedHashMap<>();
				change.put("old_name", string(object, "old_name", "oldName", "name"));
				change.put("new_name", string(object, "new_name", "newName"));
				changes.add(change);
			}
		}
		else {
			changes.add(Map.of("old_name", oldName != null ? oldName : "",
				"new_name", newName != null ? newName : ""));
		}
		List<Map<String, Object>> result = new ArrayList<>();
		for (Map<String, String> change : changes) {
			Object renamed = base.renameVariable(program, null, target.getEntryPoint().toString(),
				change.get("old_name"), change.get("new_name"), TaskMonitor.DUMMY);
			result.add(renamed == null ? Map.of() : toMap(renamed));
		}
		return Map.of("function", ToolSupport.functionRef(target), "renamed", result,
			"count", result.size());
	}

	private static Map<String, Object> toMap(Object record) {
		Map<String, Object> map = new LinkedHashMap<>();
		for (var field : record.getClass().getRecordComponents()) {
			try {
				map.put(field.getName(), field.getAccessor().invoke(record));
			}
			catch (Exception ignored) {
			}
		}
		return map;
	}

	public Object setFunctionPrototype(Program program, String function, String prototype) {
		Function target = ToolSupport.function(program, function);
		return base.setFunctionPrototype(program, target.getEntryPoint().toString(), prototype,
			provider.getDataTypeService(), TaskMonitor.DUMMY);
	}

	public Object setVariableType(Program program, String function, String variableName,
			String newType) {
		Function target = ToolSupport.function(program, function);
		if ("this".equals(variableName)) {
			return setFunctionThisType(program, function, newType);
		}
		return base.setLocalVariableType(program, target.getEntryPoint().toString(), variableName,
			newType, TaskMonitor.DUMMY);
	}

	public Object setVariables(Program program, String function, String variablesJson) {
		Function target = ToolSupport.function(program, function);
		if (variablesJson == null || variablesJson.isBlank()) {
			throw McpException.missingParameter("variables");
		}
		JsonElement parsed = JsonParser.parseString(variablesJson);
		if (!parsed.isJsonArray()) {
			throw McpException.invalidParameter("variables must be a JSON array");
		}
		List<Map<String, Object>> results = new ArrayList<>();
		for (JsonElement element : parsed.getAsJsonArray()) {
			JsonObject object = element.getAsJsonObject();
			String name = string(object, "name", "old_name", "variable_name");
			String newName = string(object, "new_name", "newName");
			String type = string(object, "type", "new_type", "data_type");
			if (type != null && !type.isEmpty()) {
				// Resolve before mutating so an invalid type cannot leave a partial rename.
				GhidraAnalysisService.resolveDataType(program, type);
			}
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("name", name);
			String effectiveName = name;
			if (newName != null && !newName.isEmpty()) {
				base.renameVariable(program, null, target.getEntryPoint().toString(), name, newName,
					TaskMonitor.DUMMY);
				row.put("new_name", newName);
				effectiveName = newName;
			}
			if (type != null && !type.isEmpty()) {
				base.setLocalVariableType(program, target.getEntryPoint().toString(), effectiveName,
					type, TaskMonitor.DUMMY);
				row.put("type", type);
			}
			results.add(row);
		}
		return Map.of("function", ToolSupport.functionRef(target), "variables", results);
	}

	public Object setVariableStorage(Program program, String function, String variableName,
			String storage) {
		Function target = ToolSupport.function(program, function);
		ToolSupport.require(variableName, "variable_name");
		ToolSupport.require(storage, "storage");
		// Resolve the variable and parse the storage before opening a transaction.
		Variable resolved = null;
		for (Variable candidate : target.getAllVariables()) {
			if (candidate.getName().equals(variableName)) {
				resolved = candidate;
				break;
			}
		}
		if (resolved == null) {
			throw McpException.notFound("Variable '" + variableName + "' not found in "
				+ target.getName());
		}
		int size = resolved.getDataType() != null ? resolved.getDataType().getLength()
				: resolved.getLength();
		VariableStorage newStorage = parseStorage(program, storage, size);
		boolean enableCustom = resolved instanceof Parameter && !target.hasCustomVariableStorage();
		Variable selected = resolved;
		return write(program, "Set variable storage", () -> {
			Variable variable = selected;
			boolean custom = false;
			if (enableCustom) {
				target.setCustomVariableStorage(true);
				custom = true;
				for (Variable candidate : target.getAllVariables()) {
					if (candidate.getName().equals(variableName)) {
						variable = candidate;
						break;
					}
				}
			}
			String previous = variable.getVariableStorage().toString();
			variable.setDataType(variable.getDataType(), newStorage, true, SourceType.USER_DEFINED);
			return ToolSupport.map("status", "success", "variable", variableName,
				"function", target.getName(), "address", target.getEntryPoint().toString(),
				"previous_storage", previous, "storage",
				variable.getVariableStorage().toString(),
				"requested_storage", storage, "custom_storage_enabled", custom);
		});
	}

	public Object createFunction(Program program, String address, String name, String bodyEnd) {
		Address entry = ToolSupport.address(program, address);
		// Validate the entry and optional body end before opening a transaction.
		Function existing = program.getFunctionManager().getFunctionAt(entry);
		if (existing != null) {
			throw McpException.conflict("Function '" + existing.getName()
				+ "' already exists at " + entry);
		}
		Address bodyEndAddress = bodyEnd != null && !bodyEnd.isEmpty()
				? ToolSupport.address(program, bodyEnd) : null;
		if (bodyEndAddress != null && bodyEndAddress.compareTo(entry) < 0) {
			throw McpException.invalidParameter("body_end " + bodyEndAddress
				+ " precedes the function entry " + entry);
		}
		// Compute the body and generated name before opening a transaction.
		AddressSet body;
		if (bodyEndAddress != null) {
			body = new AddressSet(entry, bodyEndAddress);
		}
		else {
			Address end = program.getMemory().getBlock(entry) != null
					? program.getMemory().getBlock(entry).getEnd() : entry.add(16);
			Function next = null;
			for (Function candidate : program.getFunctionManager().getFunctions(true)) {
				if (candidate.getEntryPoint().compareTo(entry) > 0
						&& (next == null || candidate.getEntryPoint().compareTo(next.getEntryPoint()) < 0)) {
					next = candidate;
				}
			}
			if (next != null && next.getEntryPoint().compareTo(end) <= 0) {
				end = next.getEntryPoint().subtract(1);
			}
			body = new AddressSet(entry, end);
		}
		String generated = name == null || name.isEmpty()
				? "FUN_" + entry.toString().replace(':', '_') : name;
		return write(program, "Create function", () -> {
			Function function = program.getFunctionManager().createFunction(
				generated, entry, body, SourceType.USER_DEFINED);
			return ToolSupport.functionInfo(function);
		});
	}

	public Object deleteFunction(Program program, String address) {
		Function target = ToolSupport.function(program, address);
		return write(program, "Delete function", () -> {
			String name = target.getName(true);
			Address entry = target.getEntryPoint();
			program.getFunctionManager().removeFunction(entry);
			return ToolSupport.map("address", entry.toString(), "name", name, "deleted", true);
		});
	}

	public Object setFunctionNoReturn(Program program, String function, boolean noReturn) {
		Function target = ToolSupport.function(program, function);
		return write(program, "Set no-return", () -> {
			target.setNoReturn(noReturn);
			return ToolSupport.map("address", target.getEntryPoint().toString(),
				"name", target.getName(true), "no_return", target.hasNoReturn());
		});
	}

	public Object setFunctionCallingConvention(Program program, String function, String convention) {
		Function target = ToolSupport.function(program, function);
		ToolSupport.require(convention, "calling_convention");
		// Refuse an unknown convention before opening a transaction.
		if (program.getCompilerSpec().getCallingConvention(convention) == null) {
			throw McpException.invalidParameter("Unknown calling convention: " + convention);
		}
		return write(program, "Set calling convention", () -> {
			target.setCallingConvention(convention);
			return ToolSupport.map("address", target.getEntryPoint().toString(),
				"name", target.getName(true), "calling_convention", target.getCallingConventionName());
		});
	}

	public Object setFunctionThisType(Program program, String function, String thisType) {
		Function target = ToolSupport.function(program, function);
		ToolSupport.require(thisType, "this_type");
		String typeName = thisType.endsWith("*") ? thisType.trim() : thisType.trim() + " *";
		// Resolve and validate the type before opening a transaction.
		DataType pointerType = GhidraAnalysisService.resolveDataType(program, typeName);
		if (!(pointerType instanceof Pointer pointer)
				|| !(pointer.getDataType() instanceof ghidra.program.model.data.Structure)) {
			throw McpException.invalidParameter("this_type must point to an existing structure: " + thisType);
		}
		String className = pointer.getDataType().getName();
		return write(program, "Set this type", () -> {
			SymbolTable symbols = program.getSymbolTable();
			Namespace global = program.getGlobalNamespace();
			Namespace existing = symbols.getNamespace(className, global);
			ghidra.program.model.listing.GhidraClass ghidraClass;
			if (existing instanceof ghidra.program.model.listing.GhidraClass cls) {
				ghidraClass = cls;
			}
			else if (existing != null) {
				ghidraClass = symbols.convertNamespaceToClass(existing);
			}
			else {
				ghidraClass = symbols.createClass(global, className, SourceType.USER_DEFINED);
			}
			target.getSymbol().setNamespace(ghidraClass);
			return ToolSupport.map("function", target.getName(true),
				"address", target.getEntryPoint().toString(), "class", className,
				"this_type", typeName);
		});
	}

	public Object batchRenameFunctionComponents(Program program, String function, String newName,
			String prototype, String variablesJson) {
		Function target = ToolSupport.function(program, function);
		Map<String, Object> out = new LinkedHashMap<>();
		if (newName != null && !newName.isEmpty()) {
			out.put("renamed", renameFunction(program, target.getEntryPoint().toString(), newName));
			target = ToolSupport.function(program, target.getEntryPoint().toString());
		}
		if (prototype != null && !prototype.isEmpty()) {
			out.put("prototype", setFunctionPrototype(program,
				target.getEntryPoint().toString(), prototype));
		}
		if (variablesJson != null && !variablesJson.isEmpty()) {
			out.put("variables", setVariables(program, target.getEntryPoint().toString(), variablesJson));
		}
		return out;
	}

	public Object listClassMembers(Program program, String className) {
		ToolSupport.require(className, "class_name");
		List<Map<String, Object>> rows = new ArrayList<>();
		SymbolTable symbols = program.getSymbolTable();
		Namespace namespace = resolveNamespace(symbols, program.getGlobalNamespace(), className);
		if (namespace == null) {
			throw McpException.notFound("Class not found: " + className);
		}
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			if (namespace.equals(function.getParentNamespace())) {
				rows.add(ToolSupport.functionInfo(function));
			}
		}
		return Map.of("class", className, "members", rows, "count", rows.size());
	}

	private static Namespace resolveNamespace(SymbolTable symbols, Namespace global, String path) {
		String trimmed = path.trim();
		Namespace namespace = symbols.getNamespace(trimmed, global);
		if (namespace != null) {
			return namespace;
		}
		if (!trimmed.contains("::")) {
			return null;
		}
		Namespace current = global;
		for (String part : trimmed.split("::")) {
			if (part.isEmpty()) {
				continue;
			}
			Namespace next = symbols.getNamespace(part, current);
			if (next == null) {
				return null;
			}
			current = next;
		}
		return current.equals(global) ? null : current;
	}

	public Object addFunctionTag(Program program, String function, String tags) {
		Function target = ToolSupport.function(program, function);
		return write(program, "Add function tags", () -> {
			List<String> added = new ArrayList<>();
			for (String tag : ToolSupport.csv(tags)) {
				if (target.addTag(tag)) {
					added.add(tag);
				}
			}
			return ToolSupport.map("function", target.getName(true),
				"address", target.getEntryPoint().toString(), "added", added);
		});
	}

	public Object removeFunctionTag(Program program, String function, String tags) {
		Function target = ToolSupport.function(program, function);
		return write(program, "Remove function tags", () -> {
			List<String> removed = new ArrayList<>();
			for (String tag : ToolSupport.csv(tags)) {
				target.removeTag(tag);
				removed.add(tag);
			}
			return ToolSupport.map("function", target.getName(true),
				"address", target.getEntryPoint().toString(), "removed", removed);
		});
	}

	public Object listFunctionTags(Program program) {
		FunctionTagManager manager = program.getFunctionManager().getFunctionTagManager();
		List<Map<String, Object>> rows = new ArrayList<>();
		for (FunctionTag tag : manager.getAllFunctionTags()) {
			rows.add(ToolSupport.map("name", tag.getName(), "comment", tag.getComment(),
				"use_count", manager.getUseCount(tag)));
		}
		rows.sort(Comparator.comparing(row -> String.valueOf(row.get("name"))));
		return Map.of("tags", rows, "count", rows.size());
	}

	// ---------------------------------------------------------------------------------------
	// Cross references / call graphs
	// ---------------------------------------------------------------------------------------

	public Object getXrefsTo(Program program, String address, String addresses, int offset, int limit) {
		if (addresses != null && !addresses.isBlank()) {
			Map<String, Object> result = new LinkedHashMap<>();
			for (String item : ToolSupport.csv(addresses)) {
				Address addr = ToolSupport.address(program, item);
				result.put(item, ToolSupport.xrefsTo(program, addr, 0, Page.MAX_LIMIT));
			}
			return Map.of("xrefs", result, "count", result.size());
		}
		Address addr = ToolSupport.address(program, address);
		List<Map<String, Object>> rows = ToolSupport.xrefsTo(program, addr, offset, limit);
		Map<String, Object> map = ToolSupport.paged("xrefs", rows, offset, limit);
		map.put("address", addr.toString());
		return map;
	}

	public Object getXrefsFrom(Program program, String address, int offset, int limit) {
		Address addr = ToolSupport.address(program, address);
		List<Map<String, Object>> rows = ToolSupport.xrefsFrom(program, addr, offset, limit);
		Map<String, Object> map = ToolSupport.paged("xrefs", rows, offset, limit);
		map.put("address", addr.toString());
		return map;
	}

	public Object addMemoryReference(Program program, String from, String to, String refType,
			String sourceType, int operandIndex) {
		Address fromAddress = ToolSupport.address(program, from);
		Address toAddress = ToolSupport.address(program, to);
		RefType type = refType(program, refType);
		SourceType source = "USER_DEFINED".equalsIgnoreCase(sourceType) || sourceType == null
				? SourceType.USER_DEFINED : SourceType.ANALYSIS;
		return write(program, "Add memory reference", () -> {
			Reference reference = program.getReferenceManager().addMemoryReference(fromAddress,
				toAddress, type, source, operandIndex);
			return ToolSupport.map("from", fromAddress.toString(), "to", toAddress.toString(),
				"type", reference.getReferenceType().getName(), "operand_index",
				reference.getOperandIndex());
		});
	}

	public Object removeReference(Program program, String from, String to, String refType) {
		Address fromAddress = ToolSupport.address(program, from);
		Address toAddress = to == null || to.isBlank() ? null : ToolSupport.address(program, to);
		return write(program, "Remove reference", () -> {
			ReferenceManager manager = program.getReferenceManager();
			int removed = 0;
			for (Reference reference : manager.getReferencesFrom(fromAddress)) {
				if (toAddress != null && !reference.getToAddress().equals(toAddress)) {
					continue;
				}
				if (refType != null && !refType.isBlank()
						&& !reference.getReferenceType().getName().equalsIgnoreCase(refType)) {
					continue;
				}
				manager.delete(reference);
				removed++;
			}
			return ToolSupport.map("from", fromAddress.toString(),
				"to", toAddress != null ? toAddress.toString() : null, "removed", removed);
		});
	}

	public Object getFunctionCallGraph(Program program, String function, String direction, int depth,
			int limit) {
		Function root = ToolSupport.function(program, function);
		int maxDepth = Math.max(1, Math.min(depth, 10));
		int maxNodes = Math.max(1, Math.min(limit, Page.MAX_LIMIT));
		List<Map<String, Object>> nodes = new ArrayList<>();
		List<Map<String, Object>> edges = new ArrayList<>();
		Set<String> visited = new LinkedHashSet<>();
		java.util.ArrayDeque<Map.Entry<Function, Integer>> queue = new java.util.ArrayDeque<>();
		queue.add(Map.entry(root, 0));
		while (!queue.isEmpty() && nodes.size() < maxNodes) {
			Map.Entry<Function, Integer> entry = queue.removeFirst();
			Function current = entry.getKey();
			int currentDepth = entry.getValue();
			if (!visited.add(current.getEntryPoint().toString())) {
				continue;
			}
			nodes.add(ToolSupport.functionInfo(current));
			if (currentDepth >= maxDepth) {
				continue;
			}
			if (!"callees".equalsIgnoreCase(direction)) {
				for (Reference reference : program.getReferenceManager().getReferencesTo(current.getEntryPoint())) {
					if (!reference.getReferenceType().isCall()) {
						continue;
					}
					Function caller = program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
					if (caller != null) {
						edges.add(ToolSupport.map("from", caller.getEntryPoint().toString(),
							"to", current.getEntryPoint().toString(), "direct", !reference.getReferenceType().isComputed()));
						queue.add(Map.entry(caller, currentDepth + 1));
					}
				}
			}
			if (!"callers".equalsIgnoreCase(direction)) {
				for (Map<String, Object> callee : callees(program, current)) {
					String target = (String) callee.get("target");
					if (target == null) {
						continue;
					}
					Address to = program.getAddressFactory().getAddress(target);
					Function targetFunction = program.getFunctionManager().getFunctionAt(to);
					if (targetFunction != null) {
						edges.add(ToolSupport.map("from", current.getEntryPoint().toString(),
							"to", targetFunction.getEntryPoint().toString(),
							"direct", callee.get("direct")));
						queue.add(Map.entry(targetFunction, currentDepth + 1));
					}
				}
			}
		}
		return Map.of("root", ToolSupport.functionRef(root), "nodes", nodes,
			"edges", edges, "depth", maxDepth);
	}

	public Object getFullCallGraph(Program program, int offset, int limit) {
		List<Map<String, Object>> nodes = new ArrayList<>();
		List<Map<String, Object>> edges = new ArrayList<>();
		Set<String> nodeSet = new LinkedHashSet<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			String address = function.getEntryPoint().toString();
			if (nodeSet.add(address)) {
				nodes.add(ToolSupport.map("name", function.getName(true), "address", address));
			}
			for (Reference reference : program.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
				if (reference.getReferenceType().isCall()) {
					edges.add(ToolSupport.map("from", reference.getFromAddress().toString(),
						"to", address, "direct", !reference.getReferenceType().isComputed()));
				}
			}
		}
		Map<String, Object> map = ToolSupport.paged("nodes", nodes, offset, limit);
		map.put("edges", edges);
		map.put("edge_count", edges.size());
		return map;
	}

	public Object analyzeCallGraph(Program program, String from, String to, int maxDepth) {
		Function start = ToolSupport.function(program, from);
		Function target = ToolSupport.function(program, to);
		int depth = Math.max(1, Math.min(maxDepth <= 0 ? 8 : maxDepth, 20));
		List<List<String>> paths = new ArrayList<>();
		java.util.ArrayDeque<List<Function>> queue = new java.util.ArrayDeque<>();
		queue.add(List.of(start));
		while (!queue.isEmpty() && paths.size() < 20) {
			List<Function> path = queue.removeFirst();
			Function last = path.get(path.size() - 1);
			if (last.getEntryPoint().equals(target.getEntryPoint()) && path.size() > 1) {
				List<String> names = new ArrayList<>();
				for (Function f : path) {
					names.add(f.getName(true) + "@" + f.getEntryPoint());
				}
				paths.add(names);
				continue;
			}
			if (path.size() > depth) {
				continue;
			}
			for (Map<String, Object> callee : callees(program, last)) {
				String address = (String) callee.get("target");
				if (address == null) {
					continue;
				}
				Function next = program.getFunctionManager().getFunctionAt(
					program.getAddressFactory().getAddress(address));
				if (next == null) {
					continue;
				}
				boolean loop = false;
				for (Function existing : path) {
					if (existing.getEntryPoint().equals(next.getEntryPoint())) {
						loop = true;
						break;
					}
				}
				if (!loop) {
					List<Function> copy = new ArrayList<>(path);
					copy.add(next);
					queue.add(copy);
				}
			}
		}
		return Map.of("from", ToolSupport.functionRef(start), "to", ToolSupport.functionRef(target),
			"paths", paths, "count", paths.size(), "max_depth", depth);
	}

	public Object getAssemblyContext(Program program, String address, int before, int after) {
		Address target = ToolSupport.address(program, address);
		int beforeCount = Math.max(0, Math.min(before, 100));
		int afterCount = Math.max(0, Math.min(after, 100));
		List<Map<String, Object>> rows = new ArrayList<>();
		Instruction instruction = program.getListing().getInstructionAt(target);
		if (instruction == null) {
			instruction = program.getListing().getInstructionContaining(target);
		}
		if (instruction == null) {
			throw McpException.notFound("No instruction at " + target);
		}
		Instruction cursor = instruction;
		for (int i = 0; i < beforeCount; i++) {
			cursor = program.getListing().getInstructionBefore(cursor.getAddress());
			if (cursor == null) {
				break;
			}
		}
		List<Instruction> window = new ArrayList<>();
		while (cursor != null && window.size() < beforeCount + afterCount + 1) {
			window.add(cursor);
			cursor = program.getListing().getInstructionAfter(cursor.getAddress());
		}
		for (Instruction item : window) {
			Map<String, Object> row = ToolSupport.instruction(program, item);
			row.put("is_target", item.getAddress().equals(instruction.getAddress()));
			rows.add(row);
		}
		return Map.of("address", target.toString(), "instructions", rows);
	}

	// ---------------------------------------------------------------------------------------
	// Comments
	// ---------------------------------------------------------------------------------------

	public Object getComment(Program program, String address, String addresses) {
		List<Map<String, Object>> rows = new ArrayList<>();
		if (addresses != null && !addresses.isBlank()) {
			for (String item : ToolSupport.csv(addresses)) {
				rows.add(commentAt(program, item));
			}
		}
		else {
			rows.add(commentAt(program, address));
		}
		if (rows.size() == 1) {
			return rows.get(0);
		}
		int withComments = 0;
		for (Map<String, Object> row : rows) {
			if (Boolean.TRUE.equals(row.get("has_comment"))) {
				withComments++;
			}
		}
		return Map.of("results", rows, "requested", rows.size(),
			"with_comments", withComments, "count", rows.size());
	}

	private Map<String, Object> commentAt(Program program, String address) {
		Address addr = ToolSupport.address(program, address);
		Listing listing = program.getListing();
		Map<String, Object> row = new LinkedHashMap<>();
		row.put("address", addr.toString());
		String first = null;
		boolean has = false;
		for (CommentType type : CommentType.values()) {
			String value = listing.getComment(type, addr);
			row.put(type.name().toLowerCase(Locale.ROOT), value);
			if (value != null && !value.isEmpty()) {
				has = true;
				if (first == null) {
					first = value;
				}
			}
		}
		row.put("comment", first);
		row.put("has_comment", has);
		return row;
	}

	public Object setComment(Program program, String address, String comment, String type,
			String structName) {
		if (structName != null && !structName.isEmpty()) {
			String value = comment != null ? comment : "";
			// Resolve the structure before opening a transaction.
			DataType dataType = ToolSupport.findType(program.getDataTypeManager(), structName);
			if (!(dataType instanceof ghidra.program.model.data.Composite composite)) {
				throw McpException.notFound("Structure not found: " + structName);
			}
			return write(program, "Set structure description", () -> {
				composite.setDescription(value);
				return ToolSupport.map("struct_name", structName, "description", value);
			});
		}
		if (comment == null) {
			throw McpException.missingParameter("comment");
		}
		Address addr = ToolSupport.address(program, address);
		CommentType commentType = ToolSupport.commentType(type);
		return write(program, "Set comment", () -> {
			program.getListing().setComment(addr, commentType, comment.isEmpty() ? null : comment);
			return ToolSupport.map("address", addr.toString(),
				"comment_type", commentType.name(),
				"comment", program.getListing().getComment(commentType, addr));
		});
	}

	public Object batchSetComments(Program program, String commentsJson) {
		if (commentsJson == null || commentsJson.isBlank()) {
			throw McpException.missingParameter("comments");
		}
		JsonElement parsed = JsonParser.parseString(commentsJson);
		if (!parsed.isJsonArray()) {
			throw McpException.invalidParameter("comments must be a JSON array");
		}
		List<Map<String, Object>> results = new ArrayList<>();
		for (JsonElement element : parsed.getAsJsonArray()) {
			JsonObject object = element.getAsJsonObject();
			String address = string(object, "address");
			String comment = string(object, "comment", "text");
			String type = string(object, "type", "kind");
			results.add((Map<String, Object>) setComment(program, address, comment, type, null));
		}
		return Map.of("comments", results, "count", results.size());
	}

	public Object clearFunctionComments(Program program, String function) {
		Function target = ToolSupport.function(program, function);
		return write(program, "Clear function comments", () -> {
			Listing listing = program.getListing();
			int cleared = 0;
			InstructionIterator instructions = listing.getInstructions(target.getBody(), true);
			while (instructions.hasNext()) {
				Address address = instructions.next().getAddress();
				for (CommentType type : CommentType.values()) {
					if (listing.getComment(type, address) != null) {
						listing.setComment(address, type, null);
						cleared++;
					}
				}
			}
			return ToolSupport.map("function", target.getName(true),
				"address", target.getEntryPoint().toString(), "cleared", cleared);
		});
	}

	// ---------------------------------------------------------------------------------------
	// Symbols
	// ---------------------------------------------------------------------------------------

	public Object renameSymbol(Program program, String address, String name, String newName) {
		String replacement = newName;
		if (replacement == null || replacement.isEmpty()) {
			throw McpException.missingParameter("new_name");
		}
		if (address != null && !address.isEmpty()) {
			return base.renameData(program, address, replacement);
		}
		ToolSupport.require(name, "name");
		Symbol symbol = null;
		SymbolIterator symbols = program.getSymbolTable().getSymbols(name);
		if (symbols.hasNext()) {
			symbol = symbols.next();
		}
		if (symbol == null) {
			Function function = GhidraAnalysisService.functionByName(program, name);
			symbol = function.getSymbol();
		}
		return base.renameData(program, symbol.getAddress().toString(), replacement);
	}

	public Object createLabel(Program program, String address, String name, String labelsJson,
			boolean primary) {
		List<Map<String, String>> labels = new ArrayList<>();
		if (labelsJson != null && !labelsJson.isBlank()) {
			JsonElement parsed = JsonParser.parseString(labelsJson);
			if (!parsed.isJsonArray()) {
				throw McpException.invalidParameter("labels must be a JSON array");
			}
			for (JsonElement element : parsed.getAsJsonArray()) {
				JsonObject object = element.getAsJsonObject();
				Map<String, String> label = new LinkedHashMap<>();
				label.put("address", string(object, "address"));
				label.put("name", string(object, "name"));
				labels.add(label);
			}
		}
		else {
			Map<String, String> label = new LinkedHashMap<>();
			label.put("address", address != null ? address : "");
			label.put("name", name != null ? name : "");
			labels.add(label);
		}
		// Parse addresses and names before opening a transaction.
		List<LabelTarget> targets = new ArrayList<>();
		for (Map<String, String> label : labels) {
			Address addr = ToolSupport.address(program, label.get("address"));
			ToolSupport.require(label.get("name"), "name");
			for (Symbol candidate : program.getSymbolTable().getSymbols(addr)) {
				if (candidate.getName().equals(label.get("name"))) {
					throw McpException.conflict("A symbol named '" + label.get("name")
						+ "' already exists at " + addr);
				}
			}
			targets.add(new LabelTarget(addr, label.get("name")));
		}
		return write(program, "Create labels", () -> {
			List<Map<String, Object>> results = new ArrayList<>();
			for (LabelTarget label : targets) {
				Symbol symbol = program.getSymbolTable().createLabel(label.address(),
					label.name(), SourceType.USER_DEFINED);
				if (primary) {
					symbol.setPrimary();
				}
				results.add(ToolSupport.map("address", label.address().toString(),
					"name", symbol.getName(), "primary", symbol.isPrimary()));
			}
			return Map.of("labels", results, "count", results.size());
		});
	}

	public Object deleteLabel(Program program, String address, String name, String labelsJson) {
		List<Map<String, String>> labels = new ArrayList<>();
		if (labelsJson != null && !labelsJson.isBlank()) {
			JsonElement parsed = JsonParser.parseString(labelsJson);
			if (!parsed.isJsonArray()) {
				throw McpException.invalidParameter("labels must be a JSON array");
			}
			for (JsonElement element : parsed.getAsJsonArray()) {
				JsonObject object = element.getAsJsonObject();
				Map<String, String> label = new LinkedHashMap<>();
				label.put("address", string(object, "address"));
				label.put("name", string(object, "name"));
				labels.add(label);
			}
		}
		else {
			Map<String, String> label = new LinkedHashMap<>();
			label.put("address", address != null ? address : "");
			label.put("name", name != null ? name : "");
			labels.add(label);
		}
		// Parse the addresses before opening a transaction.
		List<LabelTarget> targets = new ArrayList<>();
		for (Map<String, String> label : labels) {
			targets.add(new LabelTarget(ToolSupport.address(program, label.get("address")),
				label.get("name")));
		}
		return write(program, "Delete labels", () -> {
			List<Map<String, Object>> results = new ArrayList<>();
			for (LabelTarget label : targets) {
				Address addr = label.address();
				Symbol symbol = null;
				for (Symbol candidate : program.getSymbolTable().getSymbols(addr)) {
					if (label.name() == null || label.name().isEmpty()
							|| candidate.getName().equals(label.name())) {
						symbol = candidate;
						break;
					}
				}
				if (symbol != null) {
					String nameValue = symbol.getName();
					symbol.delete();
					results.add(ToolSupport.map("address", addr.toString(), "name", nameValue,
						"deleted", true));
				}
				else {
					results.add(ToolSupport.map("address", addr.toString(),
						"name", label.name(), "deleted", false));
				}
			}
			return Map.of("labels", results, "count", results.size());
		});
	}

	public Object canRenameAtAddress(Program program, String address) {
		Address addr = ToolSupport.address(program, address);
		boolean inMemory = program.getMemory().contains(addr);
		boolean hasCodeUnit = program.getListing().getCodeUnitAt(addr) != null;
		return ToolSupport.map("address", addr.toString(), "in_memory", inMemory,
			"has_code_unit", hasCodeUnit, "can_rename", inMemory || hasCodeUnit);
	}

	// ---------------------------------------------------------------------------------------
	// Helpers
	// ---------------------------------------------------------------------------------------

	private static int countRefs(Program program, Address address) {
		int count = 0;
		for (Reference ignored : program.getReferenceManager().getReferencesTo(address)) {
			count++;
		}
		return count;
	}

	private static boolean isStringType(DataType type) {
		if (type == null) {
			return false;
		}
		String name = type.getName().toLowerCase(Locale.ROOT);
		return name.contains("string") || name.contains("unicode") || name.equals("char");
	}

	private static String classify(Function function, Program program) {
		if (function.isExternal()) {
			return "external";
		}
		if (function.isThunk()) {
			return "thunk";
		}
		String name = function.getName();
		if (name.startsWith("FUN_") || name.startsWith("thunk_FUN_")) {
			return "library";
		}
		return "user";
	}

	private static List<Map<String, Object>> commentsIn(Program program, Function function) {
		List<Map<String, Object>> rows = new ArrayList<>();
		Listing listing = program.getListing();
		InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
		while (instructions.hasNext()) {
			Instruction instruction = instructions.next();
			for (CommentType type : CommentType.values()) {
				String value = listing.getComment(type, instruction.getAddress());
				if (value != null && !value.isEmpty()) {
					rows.add(ToolSupport.map("address", instruction.getAddress().toString(),
						"type", type.name(), "comment", value));
				}
			}
		}
		return rows;
	}

	private static byte[] parseBytes(String text, int count) {
		if (text == null || text.isBlank()) {
			throw McpException.missingParameter("bytes");
		}
		String cleaned = text.replaceAll("\\s+", "").replace("0x", "").replace("\\x", "");
		if (cleaned.length() % 2 != 0) {
			throw McpException.invalidParameter("bytes must be an even number of hex digits");
		}
		int length = count > 0 ? Math.min(count, cleaned.length() / 2) : cleaned.length() / 2;
		byte[] bytes = new byte[length];
		for (int i = 0; i < length; i++) {
			try {
				bytes[i] = (byte) Integer.parseInt(cleaned.substring(i * 2, i * 2 + 2), 16);
			}
			catch (NumberFormatException e) {
				throw McpException.invalidParameter("bytes must be hexadecimal digits");
			}
		}
		return bytes;
	}

	private static RefType refType(Program program, String name) {
		if (name == null || name.isBlank()) {
			return RefType.DATA;
		}
		String wanted = name.trim();
		for (RefType type : RefTypeFactory.getMemoryRefTypes()) {
			if (type.getName().equalsIgnoreCase(wanted)) {
				return type;
			}
		}
		for (RefType type : RefTypeFactory.getDataRefTypes()) {
			if (type.getName().equalsIgnoreCase(wanted)) {
				return type;
			}
		}
		return switch (wanted.toUpperCase(Locale.ROOT)) {
			case "DATA" -> RefType.DATA;
			case "READ" -> RefType.READ;
			case "WRITE" -> RefType.WRITE;
			case "UNCONDITIONAL_CALL" -> (RefType) RefType.UNCONDITIONAL_CALL;
			case "CONDITIONAL_CALL" -> (RefType) RefType.CONDITIONAL_CALL;
			case "UNCONDITIONAL_JUMP" -> (RefType) RefType.UNCONDITIONAL_JUMP;
			case "CONDITIONAL_JUMP" -> (RefType) RefType.CONDITIONAL_JUMP;
			case "COMPUTED_CALL" -> (RefType) RefType.COMPUTED_CALL;
			case "COMPUTED_JUMP" -> (RefType) RefType.COMPUTED_JUMP;
			default -> throw McpException.invalidParameter("Unknown reference type: " + name);
		};
	}

	private static VariableStorage parseStorage(Program program, String spec, int defaultSize) {
		if (spec == null || spec.isBlank()) {
			throw McpException.invalidParameter("Storage specification is empty");
		}
		List<Varnode> varnodes = new ArrayList<>();
		for (String rawPiece : spec.split(",")) {
			String piece = rawPiece.trim();
			if (piece.isEmpty()) {
				continue;
			}
			int size = -1;
			String location = piece;
			int bracket = piece.lastIndexOf(']');
			int colon = piece.lastIndexOf(':');
			if (colon > bracket && colon > 0 && colon < piece.length() - 1) {
				String tail = piece.substring(colon + 1).trim();
				if (tail.matches("\\d+")) {
					size = Integer.parseInt(tail);
					location = piece.substring(0, colon).trim();
				}
			}
			if (location.toLowerCase(Locale.ROOT).startsWith("stack[")) {
				int close = location.indexOf(']');
				if (close < 0) {
					throw McpException.invalidParameter("Unterminated stack offset in '" + piece + "'");
				}
				int offset;
				try {
					offset = Long.decode(location.substring("stack[".length(), close).trim()).intValue();
				}
				catch (Exception e) {
					throw McpException.invalidParameter("Invalid stack offset in '" + piece + "'");
				}
				int stackSize = size > 0 ? size : defaultSize;
				Address stackAddress = program.getAddressFactory().getStackSpace().getAddress(offset);
				varnodes.add(new Varnode(stackAddress, stackSize));
				continue;
			}
			Register register = program.getRegister(location);
			if (register == null) {
				throw McpException.invalidParameter("Unknown register '" + location + "'");
			}
			int registerSize = size > 0 ? size
					: (defaultSize > 0 ? defaultSize : register.getMinimumByteSize());
			varnodes.add(new Varnode(register.getAddress(), registerSize));
		}
		if (varnodes.isEmpty()) {
			throw McpException.invalidParameter("Storage specification named no locations");
		}
		try {
			return new VariableStorage(program, varnodes.toArray(new Varnode[0]));
		}
		catch (InvalidInputException e) {
			throw McpException.invalidParameter("Invalid variable storage: " + e.getMessage());
		}
	}

	/** A label address/name resolved before a transaction opens. */
	private record LabelTarget(Address address, String name) {
	}

	private static String string(JsonObject object, String... keys) {
		for (String key : keys) {
			if (key != null && object.has(key) && !object.get(key).isJsonNull()) {
				return object.get(key).getAsString();
			}
		}
		return null;
	}

	private static String spaceType(AddressSpace space) {
		if (space.isMemorySpace()) {
			return "memory";
		}
		if (space.isRegisterSpace()) {
			return "register";
		}
		if (space.isStackSpace()) {
			return "stack";
		}
		if (space.isExternalSpace()) {
			return "external";
		}
		if (space.isConstantSpace()) {
			return "constant";
		}
		if (space.isOverlaySpace()) {
			return "overlay";
		}
		if (space.isVariableSpace()) {
			return "variable";
		}
		return "other";
	}
}
