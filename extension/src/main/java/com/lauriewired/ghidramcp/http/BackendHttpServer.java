package com.lauriewired.ghidramcp.http;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

import com.lauriewired.ghidramcp.core.AnalysisToolService;
import com.lauriewired.ghidramcp.core.CoreToolService;
import com.lauriewired.ghidramcp.core.DataTypeToolService;
import com.lauriewired.ghidramcp.core.GhidraAnalysisService;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramToolService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.framework.Application;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

/**
 * HTTP backend used by the ghidra-mcp Python server. Requests are handled one at a time on a
 * dedicated thread.
 */
public final class BackendHttpServer {

	public static final String VERSION = "2.0.0";

	private static final String BIND_ADDRESS = "0.0.0.0";
	private static final Pattern IPV4_LITERAL = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");

	@FunctionalInterface
	private interface Handler {
		Object handle(Request request, Program program);
	}

	private record Route(String method, boolean needsProgram, Handler handler) {
	}

	private final ProgramProvider provider;
	private final GhidraAnalysisService service;
	private final CoreToolService core;
	private final DataTypeToolService dataTypes;
	private final AnalysisToolService analysis;
	private final ProgramToolService programs;
	private final Map<String, Route> routes = new LinkedHashMap<>();
	private HttpServer server;
	private ExecutorService executor;

	public BackendHttpServer(ProgramProvider provider) {
		this.provider = provider;
		this.service = new GhidraAnalysisService(provider::runWrite);
		this.core = new CoreToolService(provider);
		this.dataTypes = new DataTypeToolService(provider);
		this.analysis = new AnalysisToolService(provider);
		this.programs = new ProgramToolService(provider);
		registerRoutes();
	}

	/** Starts listening on all IPv4 interfaces. Pass port 0 to pick a free port. */
	public synchronized void start(int port) throws IOException {
		stop();
		server = HttpServer.create(new InetSocketAddress(BIND_ADDRESS, port), 0);
		server.createContext("/", this::dispatch);
		executor = Executors.newSingleThreadExecutor(r -> {
			Thread t = new Thread(r, "GhidraMCP-HTTP");
			t.setDaemon(true);
			return t;
		});
		server.setExecutor(executor);
		server.start();
		Msg.info(this, "GhidraMCP backend listening on " + BIND_ADDRESS + ":" + getPort());
	}

	public synchronized int getPort() {
		return server != null ? server.getAddress().getPort() : -1;
	}

	public synchronized void stop() {
		if (server != null) {
			server.stop(1);
			server = null;
		}
		if (executor != null) {
			executor.shutdownNow();
			executor = null;
		}
	}

	private void registerRoutes() {
		routes.put("/health", new Route("GET", false, (q, p) -> health(p)));

		// ---- program / metadata ---------------------------------------------------------
		get("/get_metadata", (q, p) -> core.getMetadata(p));
		get("/get_address_spaces", (q, p) -> core.getAddressSpaces(p));
		get("/get_language_metadata", (q, p) -> core.getLanguageMetadata(p));
		get("/read_memory", (q, p) -> core.readMemory(p, q.required("address"), q.intParam("length", 64)));
		get("/get_ui_cursor", (q, p) -> core.getUiCursor(p));
		get("/convert_number", (q, p) -> core.convertNumber(q.required("value"), q.optional("format")));

		// ---- listing --------------------------------------------------------------------
		get("/find_functions", (q, p) -> core.findFunctions(p,
			q.optional("name_pattern", q.optional("pattern")), q.boolParam("regex", false),
			q.optionalInt("min_xrefs"), q.optionalInt("max_xrefs"),
			q.optional("calling_convention"), q.optionalBool("has_custom_name"),
			q.optionalBool("is_thunk"), q.optionalBool("is_external"), q.optional("tag"),
			q.optional("sort_by", "address"), q.offset(), q.limit(100)));
		get("/get_function_count", (q, p) -> core.getFunctionCount(p));
		get("/list_program_items", (q, p) -> core.listProgramItems(p, q.required("kind"),
			q.offset(), q.limit(100)));
		get("/list_strings", (q, p) -> core.listStrings(p, q.optional("filter"),
			q.intParam("min_length", 1), q.offset(), q.limit(200)));
		get("/search_strings", (q, p) -> core.searchStrings(p, q.required("pattern"),
			q.boolParam("regex", false), q.offset(), q.limit(200)));
		get("/list_globals", (q, p) -> core.listGlobals(p, q.optional("filter"),
			q.optional("type_filter"), q.intParam("min_xrefs", 0), q.offset(), q.limit(100)));
		get("/list_data_items_by_xrefs", (q, p) -> core.listDataItemsByXrefs(p,
			q.intParam("min_xrefs", 0), q.offset(), q.limit(100)));
		get("/get_entry_points", (q, p) -> core.getEntryPoints(p));
		get("/list_calling_conventions", (q, p) -> core.listCallingConventions(p));
		get("/get_external_location", (q, p) -> core.getExternalLocation(p,
			q.optional("address"), q.optional("name", q.optional("label")), q.optional("library")));

		// ---- functions ------------------------------------------------------------------
		get("/get_functions", (q, p) -> core.getFunctions(p,
			q.optional("function", q.optional("address", q.optional("name"))),
			q.optional("functions"), q.optional("fields"), q.boolParam("include_call_context", true)));
		get("/disassemble_function", (q, p) -> core.disassembleFunction(p,
			q.optional("function", q.optional("address")), q.offset(), q.limit(500)));
		post("/disassemble_bytes", (q, p) -> core.disassembleBytes(p, q.required("address"),
			q.required("bytes"), q.intParam("count", 0),
			q.boolParam("patch", q.boolParam("write", false))));
		get("/force_decompile", (q, p) -> core.forceDecompile(p,
			q.optional("function", q.optional("address"))));
		post("/rename_function", (q, p) -> core.renameFunction(p,
			first(q, "function", "address", "name"), q.required("new_name")));
		post("/rename_variables", (q, p) -> core.renameVariables(p,
			first(q, "function", "function_address", "address", "name"),
			q.optional("variables"), q.optional("old_name"), q.optional("new_name")));
		post("/set_function_prototype", (q, p) -> core.setFunctionPrototype(p,
			first(q, "function", "function_address", "address", "name"), q.required("prototype")));
		post("/set_variable_type", (q, p) -> core.setVariableType(p,
			first(q, "function", "function_address", "address", "name"),
			first(q, "variable_name", "name"), q.required("new_type")));
		post("/set_variables", (q, p) -> core.setVariables(p,
			first(q, "function", "function_address", "address", "name"), q.required("variables")));
		post("/set_variable_storage", (q, p) -> core.setVariableStorage(p,
			first(q, "function", "function_address", "address", "name"),
			q.required("variable_name"), q.required("storage")));
		post("/create_function", (q, p) -> core.createFunction(p, q.required("address"),
			q.optional("name"), q.optional("body_end")));
		post("/delete_function", (q, p) -> core.deleteFunction(p,
			first(q, "function", "function_address", "address", "name")));
		post("/set_function_no_return", (q, p) -> core.setFunctionNoReturn(p,
			first(q, "function", "function_address", "address", "name"),
			q.boolParam("no_return", true)));
		post("/set_function_calling_convention", (q, p) -> core.setFunctionCallingConvention(p,
			first(q, "function", "function_address", "address", "name"),
			q.required("calling_convention")));
		post("/set_function_this_type", (q, p) -> core.setFunctionThisType(p,
			first(q, "function", "function_address", "address", "name"),
			q.required("this_type")));
		post("/batch_rename_function_components", (q, p) -> core.batchRenameFunctionComponents(p,
			first(q, "function", "function_address", "address", "name"), q.optional("new_name"),
			q.optional("prototype"), q.optional("variables")));
		get("/list_class_members", (q, p) -> core.listClassMembers(p,
			first(q, "class_name", "name", "class")));
		post("/add_function_tag", (q, p) -> core.addFunctionTag(p,
			first(q, "function", "function_address", "address", "name"), q.required("tags")));
		post("/remove_function_tag", (q, p) -> core.removeFunctionTag(p,
			first(q, "function", "function_address", "address", "name"), q.required("tags")));
		get("/list_function_tags", (q, p) -> core.listFunctionTags(p));

		// ---- xrefs / call graph ---------------------------------------------------------
		get("/get_xrefs_to", (q, p) -> core.getXrefsTo(p, q.optional("address"),
			q.optional("addresses"), q.offset(), q.limit(100)));
		get("/get_xrefs_from", (q, p) -> core.getXrefsFrom(p, q.required("address"),
			q.offset(), q.limit(100)));
		post("/add_memory_reference", (q, p) -> core.addMemoryReference(p,
			first(q, "from_address", "from"), first(q, "to_address", "to"),
			q.optional("ref_type", "DATA"), q.optional("source_type", "USER_DEFINED"),
			q.intParam("operand_index", -1)));
		post("/remove_reference", (q, p) -> core.removeReference(p,
			first(q, "from_address", "from"), q.optional("to_address", q.optional("to")),
			q.optional("ref_type")));
		get("/get_function_call_graph", (q, p) -> core.getFunctionCallGraph(p,
			first(q, "function", "address", "name"), q.optional("direction", "both"),
			q.intParam("depth", 2), q.intParam("limit", 200)));
		get("/get_full_call_graph", (q, p) -> core.getFullCallGraph(p, q.offset(),
			q.limit(500)));
		get("/analyze_call_graph", (q, p) -> core.analyzeCallGraph(p,
			first(q, "from", "source", "from_function"), first(q, "to", "target", "to_function"),
			q.intParam("max_depth", 8)));

		// ---- comments -------------------------------------------------------------------
		get("/get_comment", (q, p) -> core.getComment(p, q.optional("address"),
			q.optional("addresses")));
		post("/set_comment", (q, p) -> core.setComment(p, q.optional("address"),
			q.optional("comment"), q.optional("type"), q.optional("struct_name")));
		post("/batch_set_comments", (q, p) -> core.batchSetComments(p,
			q.required("comments")));
		post("/clear_function_comments", (q, p) -> core.clearFunctionComments(p,
			first(q, "function", "function_address", "address", "name")));

		// ---- symbols --------------------------------------------------------------------
		post("/rename_symbol", (q, p) -> core.renameSymbol(p, q.optional("address"),
			q.optional("name", q.optional("old_name")), q.required("new_name")));
		post("/create_label", (q, p) -> core.createLabel(p, q.optional("address"),
			q.optional("name"), q.optional("labels"), q.boolParam("primary", false)));
		post("/delete_label", (q, p) -> core.deleteLabel(p, q.optional("address"),
			q.optional("name"), q.optional("labels")));
		get("/can_rename_at_address", (q, p) -> core.canRenameAtAddress(p,
			q.required("address")));

		// ---- data types -----------------------------------------------------------------
		get("/find_data_types", (q, p) -> dataTypes.findDataTypes(p,
			q.optional("pattern", q.optional("name")), q.optional("category"),
			q.offset(), q.limit(100)));
		get("/get_type_size", (q, p) -> dataTypes.getTypeSize(p,
			first(q, "type_name", "name", "struct_name")));
		get("/get_struct_layout", (q, p) -> dataTypes.getStructLayout(p,
			first(q, "struct_name", "type_name", "name")));
		get("/get_enum_values", (q, p) -> dataTypes.getEnumValues(p,
			first(q, "enum_name", "type_name", "name")));
		get("/get_valid_data_types", (q, p) -> dataTypes.getValidDataTypes(p));
		post("/create_struct", (q, p) -> dataTypes.createStruct(p, q.required("name"),
			q.required("fields"), q.boolParam("replace_placeholder", false),
			q.optional("category_path")));
		post("/create_enum", (q, p) -> dataTypes.createEnum(p, q.required("name"),
			q.required("values"), q.intParam("size", 4), q.optional("category_path")));
		post("/add_struct_field", (q, p) -> dataTypes.addStructField(p,
			first(q, "struct_name", "name"), q.required("field_name"),
			q.required("field_type"), q.intParam("offset", -1), q.optional("comment")));
		post("/remove_struct_field", (q, p) -> dataTypes.removeStructField(p,
			first(q, "struct_name", "name"), q.optional("field_name"),
			q.intParam("offset", -1)));
		post("/modify_struct_field", (q, p) -> dataTypes.modifyStructField(p,
			first(q, "struct_name", "name"), q.required("field_name"),
			q.optional("new_name"), q.optional("new_type"), q.intParam("new_offset", -1),
			q.optional("comment")));
		post("/resize_struct", (q, p) -> dataTypes.resizeStruct(p,
			first(q, "struct_name", "name"), q.intParam("new_size", 0)));
		post("/recreate_struct", (q, p) -> dataTypes.recreateStruct(p, q.required("name"),
			q.required("fields"), q.optional("category_path")));
		post("/apply_data_type", (q, p) -> dataTypes.applyDataType(p, q.required("address"),
			first(q, "type_name", "data_type", "type"), q.boolParam("clear_existing", true)));
		post("/delete_data_type", (q, p) -> dataTypes.deleteDataType(p,
			first(q, "type_name", "name"), q.boolParam("force", false)));
		post("/rename_data_type", (q, p) -> dataTypes.renameDataType(p,
			first(q, "type_name", "old_name", "name"), q.required("new_name")));
		post("/clone_data_type", (q, p) -> dataTypes.cloneDataType(p,
			first(q, "type_name", "name"), q.required("new_name"), q.optional("category_path")));

		// ---- analysis -------------------------------------------------------------------
		get("/analyze_function_completeness", (q, p) -> analysis.analyzeFunctionCompleteness(p,
			first(q, "function", "address", "name"), q.optional("addresses")));
		get("/analyze_function_complete", (q, p) -> analysis.analyzeFunctionComplete(p,
			first(q, "function", "address", "name")));
		get("/analyze_for_documentation", (q, p) -> analysis.analyzeForDocumentation(p,
			first(q, "function", "address", "name")));
		get("/find_next_undefined_function", (q, p) -> analysis.findNextUndefinedFunction(p,
			q.optional("after")));
		get("/analyze_control_flow", (q, p) -> analysis.analyzeControlFlow(p,
			first(q, "function", "address", "name")));
		get("/find_dead_code", (q, p) -> analysis.findDeadCode(p,
			q.optional("function"), q.offset(), q.limit(200)));
		get("/find_similar_functions", (q, p) -> analysis.findSimilarFunctions(p,
			q.optional("function", q.optional("address")), q.optional("functions"),
			q.offset(), q.limit(100)));
		get("/detect_array_bounds", (q, p) -> analysis.detectArrayBounds(p,
			q.required("address"), q.intParam("max_count", 1024)));
		get("/find_code_gaps", (q, p) -> analysis.findCodeGaps(p, q.offset(), q.limit(200)));
		get("/analyze_data_region", (q, p) -> analysis.analyzeDataRegion(p,
			q.required("address"), q.intParam("length", 256)));
		get("/inspect_memory_content", (q, p) -> analysis.inspectMemoryContent(p,
			q.required("address"), q.intParam("length", 256)));
		get("/search_byte_patterns", (q, p) -> analysis.searchBytePatterns(p,
			first(q, "pattern", "bytes"), q.optional("address"), q.intParam("max_results", 100)));
		get("/search_instructions", (q, p) -> analysis.searchInstructions(p,
			q.required("pattern"), q.boolParam("regex", false), q.offset(), q.limit(200)));
		get("/detect_crypto_constants", (q, p) -> analysis.detectCryptoConstants(p,
			q.offset(), q.limit(100)));
		get("/find_anti_analysis_techniques", (q, p) -> analysis.findAntiAnalysisTechniques(p,
			q.offset(), q.limit(100)));
		get("/analyze_api_call_chains", (q, p) -> analysis.analyzeApiCallChains(p,
			q.offset(), q.limit(100)));
		get("/extract_iocs_with_context", (q, p) -> analysis.extractIocs(p,
			q.offset(), q.limit(100)));

		// ---- documentation --------------------------------------------------------------
		get("/get_function_documentation", (q, p) -> analysis.getFunctionDocumentation(p,
			first(q, "function", "address", "name")));
		get("/get_function_hash", (q, p) -> analysis.getFunctionHash(p,
			first(q, "function", "address", "name"), q.optional("functions")));
		get("/diff_functions", (q, p) -> analysis.diffFunctions(p,
			first(q, "function_a", "a", "function1"), first(q, "function_b", "b", "function2"),
			q.boolParam("include_code", false)));

		// ---- program management ---------------------------------------------------------
		post("/save_program", (q, p) -> programs.saveProgram(p, q.optional("comment")));
		postNoProgram("/save_all_programs", (q, p) -> programs.saveAllPrograms(q.optional("comment")));
		getNoProgram("/list_open_programs", (q, p) -> programs.listOpenPrograms(p));
		postNoProgram("/switch_program", (q, p) -> programs.switchProgram(q.optional("name"),
			q.optional("path")));
		postNoProgram("/close_program", (q, p) -> programs.closeProgram(p, q.optional("name"),
			q.optional("path")));
		post("/reanalyze", (q, p) -> programs.reanalyze(p));
		get("/analysis_status", (q, p) -> programs.analysisStatus(p));
		get("/list_bookmarks", (q, p) -> programs.listBookmarks(p, q.optional("type"),
			q.optional("category"), q.offset(), q.limit(100)));
		post("/set_bookmark", (q, p) -> programs.setBookmark(p, q.required("address"),
			q.optional("type", "Note"), q.optional("category"), q.optional("comment")));
		post("/delete_bookmark", (q, p) -> programs.deleteBookmark(p, q.required("address"),
			q.optional("type"), q.optional("category")));
		post("/create_memory_block", (q, p) -> programs.createMemoryBlock(p, q.required("name"),
			q.required("address"), q.longParam("size", 0), q.boolParam("read", true),
			q.boolParam("write", true), q.boolParam("execute", false), q.optional("bytes"),
			q.boolParam("overlay", false)));
		post("/set_memory_block", (q, p) -> programs.setMemoryBlock(p, q.required("name"),
			q.optional("new_name"), q.boolParam("read", true), q.boolParam("write", true),
			q.boolParam("execute", false), q.optional("comment")));
		post("/delete_memory_block", (q, p) -> programs.deleteMemoryBlock(p, q.required("name")));
		post("/set_image_base", (q, p) -> programs.setImageBase(p, q.required("address")));
	}

	private static String first(Request request, String... names) {
		for (String name : names) {
			String value = request.optional(name);
			if (value != null && !value.isEmpty()) {
				return value;
			}
		}
		return null;
	}

	private void get(String path, Handler handler) {
		routes.put(path, new Route("GET", true, handler));
	}

	private void post(String path, Handler handler) {
		routes.put(path, new Route("POST", true, handler));
	}

	private void getNoProgram(String path, Handler handler) {
		routes.put(path, new Route("GET", false, handler));
	}

	private void postNoProgram(String path, Handler handler) {
		routes.put(path, new Route("POST", false, handler));
	}

	private Map<String, Object> health(Program program) {
		Map<String, Object> health = new LinkedHashMap<>();
		health.put("status", "ok");
		health.put("version", VERSION);
		health.put("ghidra_version", Application.getApplicationVersion());
		health.put("mode", provider.mode());
		health.put("capabilities", new TreeSet<>(provider.capabilities()));
		if (program != null) {
			Map<String, Object> info = new LinkedHashMap<>();
			info.put("name", program.getName());
			info.put("project_path",
				program.getDomainFile() != null ? program.getDomainFile().getPathname() : null);
			info.put("language_id", program.getLanguageID().toString());
			health.put("program", info);
		}
		else {
			health.put("program", null);
		}
		return health;
	}

	private void dispatch(HttpExchange exchange) throws IOException {
		try {
			// Browsers attach an Origin header and DNS-rebound requests carry a foreign Host.
			if (exchange.getRequestHeaders().containsKey("Origin") || !hostAllowed(exchange)) {
				throw new McpException("FORBIDDEN", 403, "Cross-origin requests are not allowed");
			}
			String path = exchange.getRequestURI().getPath();
			if (path.length() > 1 && path.endsWith("/")) {
				path = path.substring(0, path.length() - 1);
			}
			Route route = routes.get(path);
			if (route == null) {
				throw new McpException("UNKNOWN_ENDPOINT", 404, "Unknown endpoint: " + path);
			}
			if (!route.method().equalsIgnoreCase(exchange.getRequestMethod())) {
				throw new McpException("METHOD_NOT_ALLOWED", 405,
					path + " requires " + route.method());
			}
			Request request = Request.parse(exchange);
			Program program = provider.getProgram();
			if (route.needsProgram() && program == null) {
				throw McpException.noProgram();
			}
			send(exchange, 200, Json.success(route.handler().handle(request, program)));
		}
		catch (McpException e) {
			send(exchange, e.status(), Json.error(e.code(), e.getMessage()));
		}
		catch (Throwable t) {
			Msg.error(this, "GhidraMCP request failed", t);
			String message = t.getMessage() != null ? t.getMessage() : t.getClass().getName();
			send(exchange, 500, Json.error("INTERNAL_ERROR", message));
		}
	}

	private static boolean hostAllowed(HttpExchange exchange) {
		String host = exchange.getRequestHeaders().getFirst("Host");
		if (host == null) {
			return true;
		}
		int colon = host.lastIndexOf(':');
		if (colon > 0 && host.indexOf(']') < colon) {
			host = host.substring(0, colon);
		}
		host = host.toLowerCase(Locale.ROOT);
		if (host.equals("localhost") || (host.startsWith("[") && host.endsWith("]"))) {
			return true;
		}
		// Accept IP literals so LAN clients can connect by address, while still rejecting
		// arbitrary hostnames used by DNS-rebinding attacks.
		return IPV4_LITERAL.matcher(host).matches();
	}

	private static void send(HttpExchange exchange, int status, String json) throws IOException {
		byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
		exchange.sendResponseHeaders(status, bytes.length);
		try (OutputStream os = exchange.getResponseBody()) {
			os.write(bytes);
		}
	}
}
