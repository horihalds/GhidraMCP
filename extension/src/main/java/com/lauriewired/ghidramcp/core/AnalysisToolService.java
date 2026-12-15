package com.lauriewired.ghidramcp.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.task.TaskMonitor;

/**
 * Reference-compatible analysis, malware and documentation tools.
 */
public class AnalysisToolService {

	private static final double SIMILARITY_THRESHOLD = 0.6;
	private static final int MAX_SIMILARITY_SIGNATURE_CHARS = 2048;
	private static final int MAX_SIMILARITY_CANDIDATES = 500;

	private static final Pattern IPV4_PATTERN =
		Pattern.compile("(?:\\d{1,3}\\.){3}\\d{1,3}");

	// Paths are matched before the generic domain alternative so a path such as
	// /lib64/ld-linux-x86-64.so.2 is not reduced to the domain-looking "ld-linux-x86-64.so".
	private static final Pattern IOC_PATTERN = Pattern.compile(
		"(?i)(https?://[^\\s\"']+"                         // URL
			+ "|\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"           // IPv4
			+ "|\\\\{2}[^\\s\"']+"                          // UNC / Windows share
			+ "|[A-Za-z]:\\\\[^\\s\"']+"                    // Windows drive path
			+ "|(?<![A-Za-z0-9])(?:/[A-Za-z0-9._@+-]+){2,}/?" // Unix absolute path
			+ "|\\b[a-z0-9][a-z0-9.-]+\\.[a-z]{2,24}\\b)"); // generic domain

	private record TechniqueRule(String label, String technique, Pattern pattern) {
	}

	private static final List<TechniqueRule> ANTI_ANALYSIS_RULES = List.of(
		rule("IsDebuggerPresent", "anti_debug", "\\bIsDebuggerPresent\\b"),
		rule("CheckRemoteDebuggerPresent", "anti_debug", "\\bCheckRemoteDebuggerPresent\\b"),
		rule("NtQueryInformationProcess", "anti_debug", "\\bNtQueryInformationProcess\\b"),
		rule("OutputDebugString", "anti_debug", "\\bOutputDebugString[AW]?\\b"),
		rule("ptrace", "anti_debug", "\\bptrace\\b"),
		rule("VirtualBox", "anti_vm", "\\bVirtualBox\\w*"),
		rule("VMware", "anti_vm", "\\bVMware\\w*"),
		rule("vbox", "anti_vm", "\\bVBox\\w*"),
		rule("sandbox", "anti_vm", "\\bSandbox\\w*"),
		rule("GetTickCount", "timing", "\\bGetTickCount\\w*"),
		rule("QueryPerformanceCounter", "timing", "\\bQueryPerformanceCounter\\b"),
		rule("rdtsc", "timing", "\\brdtsc\\b"),
		rule("Sleep", "evasion", "\\bSleep(?:Ex)?\\b"),
		rule("NtSetInformationThread", "evasion", "\\bNtSetInformationThread\\b"),
		rule("SetUnhandledExceptionFilter", "evasion", "\\bSetUnhandledExceptionFilter\\b"));

	private static TechniqueRule rule(String label, String technique, String regex) {
		return new TechniqueRule(label, technique,
			Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
	}

	private final ProgramProvider provider;
	private final CoreToolService core;
	private final GhidraAnalysisService base;

	public AnalysisToolService(ProgramProvider provider) {
		this.provider = provider;
		this.core = new CoreToolService(provider);
		this.base = new GhidraAnalysisService(provider::runWrite);
	}

	public Object analyzeFunctionCompleteness(Program program, String function, String addresses) {
		List<Map<String, Object>> rows = new ArrayList<>();
		if (addresses != null && !addresses.isBlank()) {
			for (String item : ToolSupport.csv(addresses)) {
				rows.add(completeness(program, ToolSupport.function(program, item)));
			}
			return Map.of("functions", rows, "count", rows.size());
		}
		return completeness(program, ToolSupport.function(program, function));
	}

	public Object analyzeFunctionComplete(Program program, String function) {
		Function target = ToolSupport.function(program, function);
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("function", ToolSupport.functionInfo(target));
		out.put("completeness", completeness(program, target));
		out.put("control_flow", controlFlow(program, target));
		out.put("documentation", documentation(program, target));
		out.put("callers", core.getFunctions(program, null, target.getEntryPoint().toString(),
			"callers", true));
		return out;
	}

	public Object analyzeForDocumentation(Program program, String function) {
		Function target = ToolSupport.function(program, function);
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("function", ToolSupport.functionInfo(target));
		out.put("completeness", completeness(program, target));
		out.put("documentation", documentation(program, target));
		out.put("decompiled_code", ToolSupport.decompile(program, target, TaskMonitor.DUMMY));
		out.put("callers", core.getFunctions(program, null, target.getEntryPoint().toString(),
			"callers", true));
		out.put("callees", core.getFunctions(program, null, target.getEntryPoint().toString(),
			"callees", false));
		return out;
	}

	public Object findNextUndefinedFunction(Program program, String after) {
		Address start = after != null && !after.isBlank() ? ToolSupport.address(program, after) : null;
		List<Function> functions = new ArrayList<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			functions.add(function);
		}
		functions.sort((a, b) -> a.getEntryPoint().compareTo(b.getEntryPoint()));
		boolean seen = start == null;
		for (Function function : functions) {
			if (!seen) {
				if (function.getEntryPoint().compareTo(start) <= 0) {
					continue;
				}
				seen = true;
			}
			if (ToolSupport.isAutoName(function.getName())
					&& program.getListing().getComment(CommentType.PLATE, function.getEntryPoint()) == null) {
				return ToolSupport.map("found", true, "function", ToolSupport.functionInfo(function),
					"reason", "auto-named function without plate comment");
			}
		}
		return ToolSupport.map("found", false, "function", null);
	}

	public Object analyzeControlFlow(Program program, String function) {
		return controlFlow(program, ToolSupport.function(program, function));
	}

	private Map<String, Object> controlFlow(Program program, Function function) {
		try {
			BasicBlockModel model = new BasicBlockModel(program);
			CodeBlockIterator blocks = model.getCodeBlocksContaining(function.getBody(), TaskMonitor.DUMMY);
			int nodes = 0;
			int edges = 0;
			int conditional = 0;
			int returns = 0;
			List<Map<String, Object>> rows = new ArrayList<>();
			Set<String> blockStarts = new LinkedHashSet<>();
			while (blocks.hasNext()) {
				CodeBlock block = blocks.next();
				blockStarts.add(block.getFirstStartAddress().toString());
				nodes++;
				CodeBlockReferenceIterator destinations = block.getDestinations(TaskMonitor.DUMMY);
				while (destinations.hasNext()) {
					CodeBlockReference reference = destinations.next();
					edges++;
					if (reference.getFlowType().isConditional()) {
						conditional++;
					}
					if (reference.getFlowType().isTerminal()) {
						returns++;
					}
				}
				rows.add(ToolSupport.map("start", block.getFirstStartAddress().toString(),
					"end", block.getMaxAddress().toString(), "flow", block.getFlowType().getName()));
			}
			int complexity = edges - nodes + 2;
			return ToolSupport.map("nodes", nodes, "edges", edges,
				"cyclomatic_complexity", Math.max(1, complexity),
				"conditional_edges", conditional, "terminal_edges", returns,
				"blocks", rows);
		}
		catch (Exception e) {
			throw McpException.failed("Control-flow analysis failed: " + e.getMessage(), e);
		}
	}

	public Object findDeadCode(Program program, String function, int offset, int limit) {
		List<Map<String, Object>> rows = new ArrayList<>();
		List<Function> targets = new ArrayList<>();
		if (function != null && !function.isBlank()) {
			targets.add(ToolSupport.function(program, function));
		}
		else {
			for (Function candidate : program.getFunctionManager().getFunctions(true)) {
				if (!candidate.isExternal() && !candidate.isThunk()) {
					targets.add(candidate);
				}
			}
		}
		try {
			BasicBlockModel model = new BasicBlockModel(program);
			for (Function target : targets) {
				CodeBlockIterator iterator = model.getCodeBlocksContaining(target.getBody(), TaskMonitor.DUMMY);
				Map<String, CodeBlock> byStart = new LinkedHashMap<>();
				while (iterator.hasNext()) {
					CodeBlock block = iterator.next();
					byStart.put(block.getFirstStartAddress().toString(), block);
				}
				Set<String> reachable = new LinkedHashSet<>();
				CodeBlock entry = byStart.get(target.getEntryPoint().toString());
				if (entry == null && !byStart.isEmpty()) {
					entry = byStart.values().iterator().next();
				}
				ArrayDeque<CodeBlock> queue = new ArrayDeque<>();
				if (entry != null) {
					queue.add(entry);
				}
				while (!queue.isEmpty()) {
					CodeBlock block = queue.removeFirst();
					if (!reachable.add(block.getFirstStartAddress().toString())) {
						continue;
					}
					CodeBlockReferenceIterator destinations = block.getDestinations(TaskMonitor.DUMMY);
					while (destinations.hasNext()) {
						CodeBlockReference reference = destinations.next();
						CodeBlock destination = reference.getDestinationBlock();
						if (destination != null) {
							queue.add(destination);
						}
					}
				}
				for (CodeBlock block : byStart.values()) {
					if (!reachable.contains(block.getFirstStartAddress().toString())) {
						rows.add(ToolSupport.map("function", target.getName(true),
							"function_address", target.getEntryPoint().toString(),
							"start", block.getFirstStartAddress().toString(),
							"end", block.getMaxAddress().toString()));
					}
				}
			}
		}
		catch (Exception e) {
			throw McpException.failed("Dead-code analysis failed: " + e.getMessage(), e);
		}
		return ToolSupport.paged("dead_blocks", rows, offset, limit);
	}

	public Object findSimilarFunctions(Program program, String function, String functions, int offset, int limit) {
		List<Function> targets = new ArrayList<>();
		if (functions != null && !functions.isBlank()) {
			for (String item : ToolSupport.csv(functions)) {
				targets.add(ToolSupport.function(program, item));
			}
		}
		else {
			targets.add(ToolSupport.function(program, function));
		}
		List<Map<String, Object>> rows = new ArrayList<>();
		Set<String> targetAddresses = new LinkedHashSet<>();
		List<String> targetSignatures = new ArrayList<>();
		for (Function target : targets) {
			targetAddresses.add(target.getEntryPoint().toString());
			targetSignatures.add(opcodeSignature(program, target, MAX_SIMILARITY_SIGNATURE_CHARS));
		}
		int compared = 0;
		boolean truncated = false;
		for (Function candidate : program.getFunctionManager().getFunctions(true)) {
			if (candidate.isExternal() || targetAddresses.contains(candidate.getEntryPoint().toString())) {
				continue;
			}
			if (compared >= MAX_SIMILARITY_CANDIDATES) {
				truncated = true;
				break;
			}
			String candidateSignature =
				opcodeSignature(program, candidate, MAX_SIMILARITY_SIGNATURE_CHARS);
			if (!candidateSignature.isEmpty()) {
				for (int i = 0; i < targets.size(); i++) {
					String targetSignature = targetSignatures.get(i);
					if (targetSignature.isEmpty()) {
						continue;
					}
					int max = Math.max(targetSignature.length(), candidateSignature.length());
					int min = Math.min(targetSignature.length(), candidateSignature.length());
					// |len(a)-len(b)| is a lower bound on Levenshtein distance, so this upper
					// bound on the score safely skips dissimilar sizes without a full DP pass.
					if (max == 0
							|| 1.0 - ((double) (max - min) / max) < SIMILARITY_THRESHOLD) {
						continue;
					}
					double score = similarity(targetSignature, candidateSignature);
					if (score >= SIMILARITY_THRESHOLD) {
						Function target = targets.get(i);
						rows.add(ToolSupport.map("source", target.getName(true),
							"source_address", target.getEntryPoint().toString(),
							"candidate", candidate.getName(true),
							"candidate_address", candidate.getEntryPoint().toString(),
							"score", Math.round(score * 1000.0) / 1000.0));
					}
				}
			}
			compared++;
		}
		rows.sort((a, b) -> Double.compare((Double) b.get("score"), (Double) a.get("score")));
		Map<String, Object> result = ToolSupport.paged("similar_functions", rows, offset, limit);
		result.put("candidates_compared", compared);
		result.put("candidate_limit", MAX_SIMILARITY_CANDIDATES);
		result.put("signature_limit", MAX_SIMILARITY_SIGNATURE_CHARS);
		result.put("truncated", truncated);
		return result;
	}

	private static double similarity(String a, String b) {
		if (a.isEmpty() || b.isEmpty()) {
			return 0;
		}
		int distance = levenshtein(a, b);
		int max = Math.max(a.length(), b.length());
		return 1.0 - ((double) distance / max);
	}

	private static int levenshtein(String a, String b) {
		int[] previous = new int[b.length() + 1];
		int[] current = new int[b.length() + 1];
		for (int j = 0; j <= b.length(); j++) {
			previous[j] = j;
		}
		for (int i = 1; i <= a.length(); i++) {
			current[0] = i;
			for (int j = 1; j <= b.length(); j++) {
				int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
				current[j] = Math.min(Math.min(current[j - 1] + 1, previous[j] + 1),
					previous[j - 1] + cost);
			}
			int[] swap = previous;
			previous = current;
			current = swap;
		}
		return previous[b.length()];
	}

	public Object detectArrayBounds(Program program, String address, int maxCount) {
		Address addr = ToolSupport.address(program, address);
		Data data = program.getListing().getDataContaining(addr);
		if (data == null) {
			data = program.getListing().getDefinedDataAt(addr);
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("address", addr.toString());
		if (data == null) {
			out.put("found", false);
			return out;
		}
		DataType type = data.getDataType();
		out.put("found", true);
		out.put("label", data.getLabel());
		out.put("type", type.getDisplayName());
		out.put("size", data.getLength());
		out.put("is_array", type instanceof ghidra.program.model.data.Array);
		if (type instanceof ghidra.program.model.data.Array array) {
			out.put("element_type", array.getDataType().getDisplayName());
			out.put("element_size", array.getDataType().getLength());
			out.put("element_count", array.getNumElements());
		}
		else if (type.getLength() > 0) {
			int count = Math.max(1, Math.min(maxCount, data.getLength() / Math.max(1, type.getLength())));
			out.put("element_type", type.getDisplayName());
			out.put("element_size", type.getLength());
			out.put("element_count", count);
		}
		int xrefs = 0;
		for (Reference ignored : program.getReferenceManager().getReferencesTo(addr)) {
			xrefs++;
		}
		out.put("xref_count", xrefs);
		return out;
	}

	public Object findCodeGaps(Program program, int offset, int limit) {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!block.isExecute() || !block.isInitialized()) {
				continue;
			}
			try {
				AddressSetView undefined = program.getListing().getUndefinedRanges(
					new AddressSet(block.getStart(), block.getEnd()), true, TaskMonitor.DUMMY);
				var ranges = undefined.getAddressRanges();
				while (ranges.hasNext()) {
					var range = ranges.next();
					long size = range.getLength();
					if (size < 2) {
						continue;
					}
					rows.add(ToolSupport.map("block", block.getName(),
						"start", range.getMinAddress().toString(),
						"end", range.getMaxAddress().toString(), "size", size));
				}
			}
			catch (Exception ignored) {
			}
		}
		return ToolSupport.paged("gaps", rows, offset, limit);
	}

	public Object analyzeDataRegion(Program program, String address, int length) {
		Address start = ToolSupport.address(program, address);
		int size = Math.max(1, Math.min(length, 4096));
		Address end = start.add(size - 1L);
		List<Map<String, Object>> items = new ArrayList<>();
		DataIterator data = program.getListing().getDefinedData(start, true);
		while (data.hasNext()) {
			Data item = data.next();
			if (item.getAddress().compareTo(end) > 0) {
				break;
			}
			items.add(ToolSupport.map("address", item.getAddress().toString(),
				"label", item.getLabel(), "type", item.getDataType().getDisplayName(),
				"size", item.getLength(), "value",
				item.getValue() != null ? item.getValue().toString() : null));
		}
		return ToolSupport.map("address", start.toString(), "length", size,
			"data", items, "count", items.size());
	}

	public Object inspectMemoryContent(Program program, String address, int length) {
		Address start = ToolSupport.address(program, address);
		int size = Math.max(1, Math.min(length, 4096));
		List<Map<String, Object>> strings = new ArrayList<>();
		StringBuilder run = new StringBuilder();
		Address runStart = start;
		for (int i = 0; i < size; i++) {
			Address current = start.add(i);
			MemoryBlock block = program.getMemory().getBlock(current);
			byte value = 0;
			boolean readable = block != null && block.isInitialized();
			if (readable) {
				try {
					value = program.getMemory().getByte(current);
				}
				catch (Exception e) {
					readable = false;
				}
			}
			if (readable && value >= 0x20 && value < 0x7f) {
				if (run.length() == 0) {
					runStart = current;
				}
				run.append((char) value);
			}
			else if (run.length() > 0) {
				if (run.length() >= 4) {
					strings.add(ToolSupport.map("address", runStart.toString(),
						"value", run.toString(), "length", run.length()));
				}
				run.setLength(0);
			}
		}
		if (run.length() >= 4) {
			strings.add(ToolSupport.map("address", runStart.toString(),
				"value", run.toString(), "length", run.length()));
		}
		Object memory = base.readMemory(program, address, size);
		Map<String, Object> memoryMap = (Map<String, Object>) toMap(memory);
		return ToolSupport.map("address", start.toString(), "length", size,
			"hex", memoryMap.get("hex"), "ascii", memoryMap.get("ascii"),
			"gaps", memoryMap.get("gaps"), "strings", strings);
	}

	public Object searchBytePatterns(Program program, String pattern, String address, int maxResults) {
		ToolSupport.require(pattern, "pattern");
		byte[] bytes = new byte[pattern.length()];
		boolean[] wildcard = new boolean[pattern.length()];
		String cleaned = pattern.replaceAll("\\s+", "");
		if (cleaned.startsWith("\\x")) {
			String[] parts = cleaned.split("\\\\x");
			int index = 0;
			for (String part : parts) {
				if (part.isEmpty()) {
					continue;
				}
				bytes[index] = (byte) Integer.parseInt(part, 16);
				index++;
			}
			if (index != bytes.length) {
				bytes = java.util.Arrays.copyOf(bytes, index);
				wildcard = java.util.Arrays.copyOf(wildcard, index);
			}
		}
		else {
			String[] tokens = cleaned.split("(?<=\\G..)");
			bytes = new byte[tokens.length];
			wildcard = new boolean[tokens.length];
			for (int i = 0; i < tokens.length; i++) {
				String token = tokens[i];
				if (token.equals("??") || token.equals("**")) {
					wildcard[i] = true;
					bytes[i] = 0;
				}
				else {
					bytes[i] = (byte) Integer.parseInt(token, 16);
				}
			}
		}
		List<Map<String, Object>> matches = new ArrayList<>();
		int limit = maxResults <= 0 ? 100 : Math.min(maxResults, 1000);
		Address only = address != null && !address.isBlank() ? ToolSupport.address(program, address) : null;
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!block.isInitialized() || (only != null && !block.contains(only))) {
				continue;
			}
			Address start = only != null ? only : block.getStart();
			Address end = block.getEnd();
			byte[] buffer = new byte[4096];
			long offset = 0;
			long total = end.subtract(start) + 1;
			while (offset < total && matches.size() < limit) {
				int chunk = (int) Math.min(buffer.length, total - offset);
				try {
					Address chunkAddress = start.add(offset);
					int read = block.getBytes(chunkAddress, buffer, 0, chunk);
					for (int i = 0; i + bytes.length <= read && matches.size() < limit; i++) {
						boolean hit = true;
						for (int j = 0; j < bytes.length; j++) {
							if (!wildcard[j] && buffer[i + j] != bytes[j]) {
								hit = false;
								break;
							}
						}
						if (hit) {
							Address found = chunkAddress.add(i);
							Function containing = program.getFunctionManager().getFunctionContaining(found);
							matches.add(ToolSupport.map("address", found.toString(),
								"size", bytes.length,
								"function", containing != null ? containing.getName(true) : null));
						}
					}
				}
				catch (Exception ignored) {
				}
				offset += chunk;
			}
			if (matches.size() >= limit) {
				break;
			}
		}
		return ToolSupport.map("pattern", pattern, "matches", matches, "count", matches.size());
	}

	public Object searchInstructions(Program program, String pattern, boolean regex, int offset, int limit) {
		ToolSupport.require(pattern, "pattern");
		Pattern compiled;
		try {
			compiled = Pattern.compile(regex ? pattern : Pattern.quote(pattern), Pattern.CASE_INSENSITIVE);
		}
		catch (Exception e) {
			throw McpException.invalidParameter("Invalid regex: " + e.getMessage());
		}
		List<Map<String, Object>> rows = new ArrayList<>();
		InstructionIterator iterator = program.getListing().getInstructions(true);
		while (iterator.hasNext()) {
			Instruction instruction = iterator.next();
			if (compiled.matcher(instruction.toString()).find()) {
				Map<String, Object> row = ToolSupport.instruction(program, instruction);
				Function function = program.getFunctionManager().getFunctionContaining(instruction.getAddress());
				row.put("function", function != null ? function.getName(true) : null);
				rows.add(row);
			}
		}
		return ToolSupport.paged("instructions", rows, offset, limit);
	}

	public Object detectCryptoConstants(Program program, int offset, int limit) {
		Map<String, byte[]> signatures = new LinkedHashMap<>();
		signatures.put("AES S-box", new byte[] { 0x63, 0x7c, 0x77, 0x7b, (byte) 0xf2, 0x6b, 0x6f, (byte) 0xc5 });
		signatures.put("SHA-256 IV", new byte[] { 0x6a, 0x09, (byte) 0xe6, 0x67, (byte) 0xbb, 0x67, (byte) 0xae, (byte) 0x85 });
		signatures.put("SHA-1 IV", new byte[] { 0x67, (byte) 0xe6, 0x09, 0x6a, (byte) 0x85, (byte) 0xae, 0x67, (byte) 0xbb });
		signatures.put("MD5 IV", new byte[] { 0x01, 0x23, 0x45, 0x67, (byte) 0x89, (byte) 0xab, (byte) 0xcd, (byte) 0xef });
		signatures.put("CRC32 polynomial", new byte[] { 0x20, (byte) 0x83, (byte) 0xb8, (byte) 0xed });
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Map.Entry<String, byte[]> signature : signatures.entrySet()) {
			List<Map<String, Object>> matches = (List<Map<String, Object>>) ((Map<String, Object>)
					searchBytePatterns(program, toHex(signature.getValue()), null, 20)).get("matches");
			for (Map<String, Object> match : matches) {
				rows.add(ToolSupport.map("address", match.get("address"),
					"algorithm", signature.getKey(), "constant", toHex(signature.getValue())));
			}
		}
		return ToolSupport.paged("constants", rows, offset, limit);
	}

	public Object findAntiAnalysisTechniques(Program program, int offset, int limit) {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Symbol symbol : program.getSymbolTable().getExternalSymbols()) {
			for (TechniqueRule rule : ANTI_ANALYSIS_RULES) {
				if (rule.pattern().matcher(symbol.getName()).find()) {
					rows.add(ToolSupport.map("type", "import", "name", symbol.getName(),
						"address", symbol.getAddress().toString(),
						"technique", rule.technique()));
				}
			}
		}
		DataIterator data = program.getListing().getDefinedData(true);
		int scanned = 0;
		while (data.hasNext() && scanned++ < 20000) {
			Data item = data.next();
			String value = item.getValue() != null ? item.getValue().toString() : "";
			for (TechniqueRule rule : ANTI_ANALYSIS_RULES) {
				if (rule.pattern().matcher(value).find()) {
					rows.add(ToolSupport.map("type", "string", "name", rule.label(),
						"address", item.getAddress().toString(), "value", value,
						"technique", rule.technique()));
				}
			}
		}
		return ToolSupport.paged("techniques", rows, offset, limit);
	}

	public Object analyzeApiCallChains(Program program, int offset, int limit) {
		List<String> suspicious = List.of("VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
			"CreateRemoteThread", "LoadLibrary", "GetProcAddress", "InternetOpen",
			"HttpSendRequest", "WinExec", "ShellExecute", "CreateProcess", "RegSetValue",
			"CryptEncrypt", "IsDebuggerPresent");
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			if (function.isExternal()) {
				continue;
			}
			List<String> callees = new ArrayList<>();
			InstructionIterator instructions = program.getListing().getInstructions(function.getBody(), true);
			while (instructions.hasNext()) {
				for (Reference reference : instructions.next().getReferencesFrom()) {
					if (!reference.getReferenceType().isCall()) {
						continue;
					}
					Function callee = program.getFunctionManager().getFunctionAt(reference.getToAddress());
					if (callee != null) {
						callees.add(callee.getName());
					}
				}
			}
			List<String> hits = new ArrayList<>();
			for (String callee : callees) {
				for (String needle : suspicious) {
					if (callee.toLowerCase(Locale.ROOT).contains(needle.toLowerCase(Locale.ROOT))) {
						hits.add(callee);
						break;
					}
				}
			}
			if (hits.size() >= 2) {
				rows.add(ToolSupport.map("function", function.getName(true),
					"address", function.getEntryPoint().toString(), "apis", hits,
					"api_count", hits.size()));
			}
		}
		return ToolSupport.paged("chains", rows, offset, limit);
	}

	public Object extractIocs(Program program, int offset, int limit) {
		List<Map<String, Object>> rows = new ArrayList<>();
		DataIterator data = program.getListing().getDefinedData(true);
		int scanned = 0;
		Set<String> seen = new LinkedHashSet<>();
		while (data.hasNext() && scanned++ < 50000) {
			Data item = data.next();
			String value = item.getValue() != null ? item.getValue().toString() : "";
			if (value.isEmpty()) {
				continue;
			}
			Matcher matcher = IOC_PATTERN.matcher(value);
			while (matcher.find()) {
				String ioc = matcher.group();
				if (!seen.add(ioc)) {
					continue;
				}
				Function function = program.getFunctionManager().getFunctionContaining(item.getAddress());
				rows.add(ToolSupport.map("ioc", ioc, "type", iocType(ioc),
					"address", item.getAddress().toString(),
					"function", function != null ? function.getName(true) : null,
					"context", value));
			}
		}
		return ToolSupport.paged("iocs", rows, offset, limit);
	}

	private static String iocType(String value) {
		String lower = value.toLowerCase(Locale.ROOT);
		if (lower.startsWith("http://") || lower.startsWith("https://")) {
			return "url";
		}
		if (IPV4_PATTERN.matcher(value).matches()) {
			return "ipv4";
		}
		// Windows paths: drive-qualified (C:\...) or UNC (\\server\share).
		if (lower.startsWith("\\\\")) {
			return "path";
		}
		if (lower.length() >= 3 && Character.isLetter(lower.charAt(0))
				&& lower.charAt(1) == ':' && (lower.charAt(2) == '\\' || lower.charAt(2) == '/')) {
			return "path";
		}
		if (value.startsWith("/")) {
			return "path";
		}
		return "domain";
	}

	public Object getFunctionDocumentation(Program program, String function) {
		return documentation(program, ToolSupport.function(program, function));
	}

	private Map<String, Object> documentation(Program program, Function function) {
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("function", ToolSupport.functionInfo(function));
		out.put("plate_comment", program.getListing().getComment(CommentType.PLATE, function.getEntryPoint()));
		out.put("pre_comment", program.getListing().getComment(CommentType.PRE, function.getEntryPoint()));
		List<Map<String, Object>> comments = new ArrayList<>();
		InstructionIterator instructions = program.getListing().getInstructions(function.getBody(), true);
		while (instructions.hasNext()) {
			Instruction instruction = instructions.next();
			for (CommentType type : CommentType.values()) {
				String comment = program.getListing().getComment(type, instruction.getAddress());
				if (comment != null && !comment.isEmpty()) {
					comments.add(ToolSupport.map("address", instruction.getAddress().toString(),
						"type", type.name(), "comment", comment));
				}
			}
		}
		out.put("comments", comments);
		List<Map<String, Object>> parameters = new ArrayList<>();
		for (Parameter parameter : function.getParameters()) {
			parameters.add(ToolSupport.map("name", parameter.getName(),
				"type", parameter.getDataType().getDisplayName()));
		}
		out.put("parameters", parameters);
		List<Map<String, Object>> locals = new ArrayList<>();
		for (Variable variable : function.getLocalVariables()) {
			locals.add(ToolSupport.map("name", variable.getName(),
				"type", variable.getDataType().getDisplayName()));
		}
		out.put("locals", locals);
		return out;
	}

	public Object getFunctionHash(Program program, String function, String functions) {
		if (functions != null && !functions.isBlank()) {
			Map<String, Object> rows = new LinkedHashMap<>();
			for (String item : ToolSupport.csv(functions)) {
				Function target = ToolSupport.function(program, item);
				rows.put(item, hash(program, target));
			}
			return Map.of("functions", rows, "count", rows.size());
		}
		return hash(program, ToolSupport.function(program, function));
	}

	private Map<String, Object> hash(Program program, Function function) {
		String signature = opcodeSignature(program, function);
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] bytes = digest.digest(signature.getBytes(StandardCharsets.UTF_8));
			StringBuilder hash = new StringBuilder();
			for (byte b : bytes) {
				hash.append(String.format("%02x", b & 0xff));
			}
			int instructions = 0;
			InstructionIterator iterator = program.getListing().getInstructions(function.getBody(), true);
			while (iterator.hasNext()) {
				iterator.next();
				instructions++;
			}
			return ToolSupport.map("function", ToolSupport.functionInfo(function),
				"hash", hash.toString(), "instruction_count", instructions,
				"signature", signature.length() > 256 ? signature.substring(0, 256) : signature);
		}
		catch (Exception e) {
			throw McpException.failed("Hashing failed: " + e.getMessage(), e);
		}
	}

	public Object diffFunctions(Program program, String functionA, String functionB, boolean includeCode) {
		Function a = ToolSupport.function(program, functionA);
		Function b = ToolSupport.function(program, functionB);
		String sa = opcodeSignature(program, a);
		String sb = opcodeSignature(program, b);
		int distance = levenshtein(sa, sb);
		int max = Math.max(sa.length(), sb.length());
		List<Map<String, Object>> differences = new ArrayList<>();
		int limit = Math.min(Math.max(sa.length(), sb.length()), 200);
		for (int i = 0; i < limit; i++) {
			char ca = i < sa.length() ? sa.charAt(i) : '\0';
			char cb = i < sb.length() ? sb.charAt(i) : '\0';
			if (ca != cb) {
				differences.add(ToolSupport.map("index", i, "a", ca == '\0' ? null : String.valueOf(ca),
					"b", cb == '\0' ? null : String.valueOf(cb)));
			}
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("a", ToolSupport.functionInfo(a));
		out.put("b", ToolSupport.functionInfo(b));
		out.put("similarity", max == 0 ? 1.0 : Math.round((1.0 - (double) distance / max) * 1000.0) / 1000.0);
		out.put("edit_distance", distance);
		out.put("differences", differences);
		if (includeCode) {
			out.put("decompiled_a", ToolSupport.decompile(program, a, TaskMonitor.DUMMY));
			out.put("decompiled_b", ToolSupport.decompile(program, b, TaskMonitor.DUMMY));
		}
		return out;
	}

	// ---------------------------------------------------------------------------------------

	private Map<String, Object> completeness(Program program, Function function) {
		List<String> missing = new ArrayList<>();
		int score = 100;
		if (ToolSupport.isAutoName(function.getName())) {
			missing.add("function name");
			score -= 25;
		}
		if (program.getListing().getComment(CommentType.PLATE, function.getEntryPoint()) == null) {
			missing.add("plate comment");
			score -= 15;
		}
		if (function.getSignatureSource() == ghidra.program.model.symbol.SourceType.DEFAULT) {
			missing.add("prototype");
			score -= 15;
		}
		int unnamed = 0;
		for (Variable variable : function.getAllVariables()) {
			if (ToolSupport.isAutoName(variable.getName()) || variable.getName().matches("(iVar|param|local|uVar|in_[A-Za-z0-9]+)_?\\d*")) {
				unnamed++;
			}
		}
		if (unnamed > 0) {
			missing.add(unnamed + " unnamed variables");
			score -= Math.min(20, unnamed * 5);
		}
		int xrefs = function.getSymbol() != null ? function.getSymbol().getReferenceCount() : 0;
		if (xrefs == 0) {
			missing.add("no xrefs");
			score -= 5;
		}
		try {
			String code = ToolSupport.decompile(program, function, TaskMonitor.DUMMY);
			if (code.contains("undefined")) {
				missing.add("undefined types in decompilation");
				score -= 10;
			}
		}
		catch (Exception e) {
			missing.add("decompiler failure");
			score -= 20;
		}
		score = Math.max(0, Math.min(100, score));
		return ToolSupport.map("function", function.getName(true),
			"address", function.getEntryPoint().toString(), "score", score,
			"missing", missing, "xref_count", xrefs);
	}

	private String opcodeSignature(Program program, Function function) {
		return opcodeSignature(program, function, Integer.MAX_VALUE);
	}

	private String opcodeSignature(Program program, Function function, int maxChars) {
		StringBuilder builder = new StringBuilder();
		InstructionIterator iterator = program.getListing().getInstructions(function.getBody(), true);
		while (iterator.hasNext()) {
			Instruction instruction = iterator.next();
			String mnemonic = instruction.getMnemonicString();
			if (builder.length() + mnemonic.length() + 1 > maxChars) {
				break;
			}
			builder.append(mnemonic);
			builder.append('|');
		}
		return builder.toString();
	}

	private static String toHex(byte[] bytes) {
		StringBuilder builder = new StringBuilder();
		for (byte value : bytes) {
			builder.append(String.format("%02x", value & 0xff));
		}
		return builder.toString();
	}

	private static Map<String, Object> toMap(Object record) {
		Map<String, Object> map = new LinkedHashMap<>();
		if (record == null) {
			return map;
		}
		for (var field : record.getClass().getRecordComponents()) {
			try {
				map.put(field.getName(), field.getAccessor().invoke(record));
			}
			catch (Exception ignored) {
			}
		}
		return map;
	}
}
