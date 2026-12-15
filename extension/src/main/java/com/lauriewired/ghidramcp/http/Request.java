package com.lauriewired.ghidramcp.http;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.lauriewired.ghidramcp.core.McpException;
import com.sun.net.httpserver.HttpExchange;

/**
 * Parameters of a backend request, merged from the query string and either an
 * application/x-www-form-urlencoded body or an application/json body.
 */
public final class Request {

	private final Map<String, String> params;
	private final Map<String, JsonElement> json;

	private Request(Map<String, String> params, Map<String, JsonElement> json) {
		this.params = params;
		this.json = json;
	}

	static Request parse(HttpExchange exchange) throws IOException {
		Map<String, String> params = new HashMap<>();
		Map<String, JsonElement> json = new HashMap<>();
		decodeInto(exchange.getRequestURI().getRawQuery(), params);

		byte[] body = exchange.getRequestBody().readAllBytes();
		if (body.length > 0) {
			String text = new String(body, StandardCharsets.UTF_8);
			String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
			String trimmed = text.trim();
			boolean looksJson = (contentType != null
					&& contentType.toLowerCase().contains("application/json"))
					|| trimmed.startsWith("{") || trimmed.startsWith("[");
			if (looksJson) {
				try {
					JsonElement parsed = JsonParser.parseString(text);
					if (parsed.isJsonObject()) {
						JsonObject object = parsed.getAsJsonObject();
						for (Map.Entry<String, JsonElement> entry : object.entrySet()) {
							json.put(entry.getKey(), entry.getValue());
							JsonElement value = entry.getValue();
							if (value != null && !value.isJsonNull()) {
								params.put(entry.getKey(), value.isJsonPrimitive()
										? value.getAsString() : value.toString());
							}
						}
					}
				}
				catch (Exception ignored) {
					decodeInto(text, params);
				}
			}
			else {
				decodeInto(text, params);
			}
		}
		return new Request(params, json);
	}

	private static void decodeInto(String encoded, Map<String, String> params) {
		if (encoded == null || encoded.isEmpty()) {
			return;
		}
		for (String pair : encoded.split("&")) {
			if (pair.isEmpty()) {
				continue;
			}
			int eq = pair.indexOf('=');
			String key = eq < 0 ? pair : pair.substring(0, eq);
			String value = eq < 0 ? "" : pair.substring(eq + 1);
			params.put(URLDecoder.decode(key, StandardCharsets.UTF_8),
				URLDecoder.decode(value, StandardCharsets.UTF_8));
		}
	}

	public String optional(String name) {
		return params.get(name);
	}

	public String optional(String name, String fallback) {
		String value = params.get(name);
		return value == null ? fallback : value;
	}

	public String required(String name) {
		String value = params.get(name);
		if (value == null || value.isEmpty()) {
			throw McpException.missingParameter(name);
		}
		return value;
	}

	/** A parameter that must be present but may be empty. */
	public String present(String name) {
		String value = params.get(name);
		if (value == null) {
			throw McpException.missingParameter(name);
		}
		return value;
	}

	public JsonElement json(String name) {
		return json.get(name);
	}

	public int intParam(String name, int defaultValue) {
		String value = params.get(name);
		if (value == null || value.isEmpty()) {
			return defaultValue;
		}
		try {
			String text = value.trim();
			if (text.startsWith("0x") || text.startsWith("0X")) {
				return Integer.parseInt(text.substring(2), 16);
			}
			return Integer.parseInt(text);
		}
		catch (NumberFormatException e) {
			throw McpException.invalidParameter(name + " must be an integer (got '" + value + "')");
		}
	}

	public long longParam(String name, long defaultValue) {
		String value = params.get(name);
		if (value == null || value.isEmpty()) {
			return defaultValue;
		}
		try {
			String text = value.trim();
			if (text.startsWith("0x") || text.startsWith("0X")) {
				return Long.parseLong(text.substring(2), 16);
			}
			return Long.parseLong(text);
		}
		catch (NumberFormatException e) {
			throw McpException.invalidParameter(name + " must be an integer (got '" + value + "')");
		}
	}

	public boolean boolParam(String name, boolean defaultValue) {
		String value = params.get(name);
		if (value == null || value.isEmpty()) {
			return defaultValue;
		}
		String text = value.trim().toLowerCase();
		return text.equals("1") || text.equals("true") || text.equals("yes") || text.equals("on");
	}

	public Integer optionalInt(String name) {
		String value = params.get(name);
		return value == null || value.isEmpty() ? null : intParam(name, 0);
	}

	public Boolean optionalBool(String name) {
		String value = params.get(name);
		return value == null || value.isEmpty() ? null : boolParam(name, false);
	}

	public int offset() {
		return Math.max(0, intParam("offset", 0));
	}

	public int limit(int defaultValue) {
		return intParam("limit", defaultValue);
	}
}
