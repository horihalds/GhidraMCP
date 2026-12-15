package com.lauriewired.ghidramcp.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;

/**
 * Small, dependency-free helpers shared by the reference-compatible tool services.
 */
public final class ToolSupport {

	private ToolSupport() {
	}

	public static String str(Address address) {
		return address != null ? address.toString() : null;
	}

	public static int integer(String text, int fallback) {
		if (text == null || text.isBlank()) {
			return fallback;
		}
		try {
			String trimmed = text.trim();
			if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
				return Integer.parseInt(trimmed.substring(2), 16);
			}
			return Integer.parseInt(trimmed);
		}
		catch (NumberFormatException e) {
			throw McpException.invalidParameter("Expected an integer (got '" + text + "')");
		}
	}

	public static long longValue(String text, long fallback) {
		if (text == null || text.isBlank()) {
			return fallback;
		}
		try {
			String trimmed = text.trim();
			if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
				return Long.parseLong(trimmed.substring(2), 16);
			}
			return Long.parseLong(trimmed);
		}
		catch (NumberFormatException e) {
			throw McpException.invalidParameter("Expected an integer (got '" + text + "')");
		}
	}

	public static boolean bool(String text, boolean fallback) {
		if (text == null || text.isBlank()) {
			return fallback;
		}
		String value = text.trim().toLowerCase(Locale.ROOT);
		return value.equals("1") || value.equals("true") || value.equals("yes") || value.equals("on");
	}

	public static Address address(ghidra.program.model.listing.Program program, String text) {
		if (text == null || text.isBlank()) {
			throw McpException.missingParameter("address");
		}
		String value = text.trim();
		Address address = null;
		try {
			address = program.getAddressFactory().getAddress(value);
		}
		catch (Exception ignored) {
		}
		if (address == null) {
			int colon = value.indexOf(':');
			if (colon > 0) {
				String space = value.substring(0, colon);
				String offset = value.substring(colon + 1);
				try {
					address = program.getAddressFactory().getAddressSpace(space).getAddress(offset);
				}
				catch (Exception ignored) {
				}
			}
		}
		if (address == null) {
			throw McpException.badAddress(text);
		}
		return address;
	}

	public static Function functionAt(ghidra.program.model.listing.Program program, String text) {
		return GhidraAnalysisService.functionAt(program, text);
	}

	public static Function function(ghidra.program.model.listing.Program program, String ref) {
		if (ref == null || ref.isBlank()) {
			throw McpException.missingParameter("function");
		}
		String value = ref.trim();
		if (value.startsWith("0x") || value.matches("^[0-9a-fA-F]{4,16}$") ||
			value.contains(":")) {
			try {
				return functionAt(program, value);
			}
			catch (McpException ignored) {
				// fall through to name lookup
			}
		}
		return GhidraAnalysisService.functionByName(program, value);
	}

	public static Map<String, Object> functionRef(Function function) {
		if (function == null) {
			return null;
		}
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("name", function.getName(true));
		map.put("address", str(function.getEntryPoint()));
		return map;
	}

	public static Map<String, Object> functionInfo(Function function) {
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("name", function.getName(true));
		map.put("address", str(function.getEntryPoint()));
		map.put("signature", function.getSignature().getPrototypeString());
		map.put("calling_convention", function.getCallingConventionName());
		map.put("namespace", function.getParentNamespace().getName(true));
		map.put("body_start", str(function.getBody().getMinAddress()));
		map.put("body_end", str(function.getBody().getMaxAddress()));
		map.put("body_size", function.getBody().getNumAddresses());
		map.put("is_thunk", function.isThunk());
		map.put("is_external", function.isExternal());
		return map;
	}

	public static List<Map<String, Object>> page(List<Map<String, Object>> all, int offset, int limit) {
		int start = Math.max(0, offset);
		int size = limit <= 0 ? all.size() : Math.max(1, Math.min(limit, Page.MAX_LIMIT));
		int end = Math.min(all.size(), start + size);
		return start >= all.size() ? List.of() : all.subList(start, end);
	}

	public static Map<String, Object> paged(String key, List<?> all, int offset, int limit) {
		int start = Math.max(0, offset);
		int size = limit <= 0 ? all.size() : Math.max(1, Math.min(limit, Page.MAX_LIMIT));
		int end = Math.min(all.size(), start + size);
		List<?> items = start >= all.size() ? List.of() : all.subList(start, end);
		Map<String, Object> map = new LinkedHashMap<>();
		map.put(key, items);
		map.put("items", items);
		map.put("total", all.size());
		map.put("offset", start);
		map.put("limit", size);
		map.put("has_more", end < all.size());
		return map;
	}

	public static List<String> csv(String text) {
		List<String> out = new ArrayList<>();
		if (text == null || text.isBlank()) {
			return out;
		}
		for (String part : text.split(",")) {
			String value = part.trim();
			if (!value.isEmpty()) {
				out.add(value);
			}
		}
		return out;
	}

	public static String hexBytes(Instruction instruction) {
		try {
			byte[] bytes = instruction.getBytes();
			StringBuilder builder = new StringBuilder(bytes.length * 2);
			for (byte value : bytes) {
				builder.append(String.format("%02x", value & 0xff));
			}
			return builder.toString();
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	public static Map<String, Object> instruction(ghidra.program.model.listing.Program program,
			Instruction instruction) {
		Map<String, Object> map = new LinkedHashMap<>();
		Address address = instruction.getAddress();
		map.put("address", str(address));
		map.put("bytes", hexBytes(instruction));
		map.put("instruction", instruction.toString());
		map.put("comment", program.getListing().getComment(CommentType.EOL, address));
		return map;
	}

	public static String label(ghidra.program.model.listing.Program program, Address address) {
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
		return symbol != null ? symbol.getName(true) : null;
	}

	public static CommentType commentType(String type) {
		if (type == null || type.isBlank()) {
			return CommentType.PRE;
		}
		String value = type.trim().toLowerCase(Locale.ROOT);
		return switch (value) {
			case "plate" -> CommentType.PLATE;
			case "pre", "decompiler", "decompile" -> CommentType.PRE;
			case "eol", "disassembly", "disassemble" -> CommentType.EOL;
			case "post" -> CommentType.POST;
			case "repeatable" -> CommentType.REPEATABLE;
			default -> throw McpException.invalidParameter(
				"comment type must be plate/pre/eol/post/repeatable (got '" + type + "')");
		};
	}

	public static String decompile(ghidra.program.model.listing.Program program, Function function,
			TaskMonitor monitor) {
		DecompInterface decompiler = new DecompInterface();
		try {
			if (!decompiler.openProgram(program)) {
				throw McpException.decompileFailed(
					"Decompiler could not open program: " + decompiler.getLastMessage());
			}
			DecompileResults results = decompiler.decompileFunction(function,
				GhidraAnalysisService.DECOMPILE_TIMEOUT_SECONDS, monitor);
			if (results == null || !results.decompileCompleted()) {
				String reason = results != null ? results.getErrorMessage() : "no result";
				throw McpException.decompileFailed(
					"Decompilation of " + function.getName() + " failed: " + reason);
			}
			String code = results.getDecompiledFunction().getC();
			if (code.length() > GhidraAnalysisService.MAX_DECOMPILE_CHARS) {
				code = code.substring(0, GhidraAnalysisService.MAX_DECOMPILE_CHARS);
			}
			return code;
		}
		finally {
			decompiler.dispose();
		}
	}

	public static ghidra.program.model.pcode.HighFunction highFunction(
			ghidra.program.model.listing.Program program, Function function, TaskMonitor monitor) {
		DecompInterface decompiler = new DecompInterface();
		try {
			if (!decompiler.openProgram(program)) {
				throw McpException.decompileFailed(
					"Decompiler could not open program: " + decompiler.getLastMessage());
			}
			DecompileResults results = decompiler.decompileFunction(function,
				GhidraAnalysisService.DECOMPILE_TIMEOUT_SECONDS, monitor);
			if (results == null || !results.decompileCompleted() || results.getHighFunction() == null) {
				throw McpException.decompileFailed("Decompiler produced no high function for "
					+ function.getName());
			}
			return results.getHighFunction();
		}
		finally {
			decompiler.dispose();
		}
	}

	public static boolean isAutoName(String name) {
		return name != null && (name.startsWith("FUN_") || name.startsWith("thunk_FUN_") ||
			name.startsWith("LAB_") || name.startsWith("DAT_") || name.startsWith("sub_"));
	}

	public static DataType dataType(ghidra.program.model.listing.Program program, String name) {
		return GhidraAnalysisService.resolveDataType(program, name);
	}

	public static DataType findType(DataTypeManager manager, String name) {
		if (name == null) {
			return null;
		}
		String wanted = name.trim();
		DataType exact = null;
		DataType insensitive = null;
		var iterator = manager.getAllDataTypes();
		while (iterator.hasNext()) {
			DataType type = iterator.next();
			if (type.getName().equals(wanted) || type.getPathName().equals(wanted)) {
				exact = type;
				break;
			}
			if (insensitive == null && type.getName().equalsIgnoreCase(wanted)) {
				insensitive = type;
			}
		}
		return exact != null ? exact : insensitive;
	}

	public static String spaceName(Address address) {
		return address != null ? address.getAddressSpace().getName() : null;
	}

	/** Address in the explicit {@code SpaceName::offset} form accepted by address parsers. */
	public static String qualifiedAddress(Address address) {
		if (address == null) {
			return null;
		}
		return address.getAddressSpace().getName() + "::" + address.toString(false);
	}

	public static Map<String, Object> addressInfo(Address address) {
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("address", str(address));
		if (address != null) {
			map.put("address_space", spaceName(address));
		}
		return map;
	}

	public static List<Map<String, Object>> xrefsTo(ghidra.program.model.listing.Program program,
			Address address, int offset, int limit) {
		List<Map<String, Object>> rows = new ArrayList<>();
		FunctionManager functions = program.getFunctionManager();
		for (var reference : program.getReferenceManager().getReferencesTo(address)) {
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("from", str(reference.getFromAddress()));
			row.put("type", reference.getReferenceType().getName());
			Function from = functions.getFunctionContaining(reference.getFromAddress());
			row.put("from_function", functionRef(from));
			rows.add(row);
		}
		return page(rows, offset, limit);
	}

	public static List<Map<String, Object>> xrefsFrom(ghidra.program.model.listing.Program program,
			Address address, int offset, int limit) {
		List<Map<String, Object>> rows = new ArrayList<>();
		FunctionManager functions = program.getFunctionManager();
		for (var reference : program.getReferenceManager().getReferencesFrom(address)) {
			Address to = reference.getToAddress();
			Map<String, Object> row = new LinkedHashMap<>();
			row.put("to", str(to));
			row.put("type", reference.getReferenceType().getName());
			row.put("to_function", functionRef(functions.getFunctionAt(to)));
			row.put("to_label", label(program, to));
			rows.add(row);
		}
		return page(rows, offset, limit);
	}

	public static String languageId(ghidra.program.model.listing.Program program) {
		Language language = program.getLanguage();
		return language.getLanguageID().toString();
	}

	public static void require(String value, String name) {
		if (value == null || value.isEmpty()) {
			throw McpException.missingParameter(name);
		}
	}

	public static Map<String, Object> map(Object... pairs) {
		Map<String, Object> map = new LinkedHashMap<>();
		for (int i = 0; i + 1 < pairs.length; i += 2) {
			map.put(String.valueOf(pairs[i]), pairs[i + 1]);
		}
		return map;
	}
}
