package com.lauriewired.ghidramcp.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.UnionDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/**
 * Reference-compatible data type tools.
 */
public class DataTypeToolService {

	private final ProgramProvider provider;

	public DataTypeToolService(ProgramProvider provider) {
		this.provider = provider;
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

	public Object findDataTypes(Program program, String pattern, String category, int offset, int limit) {
		String needle = pattern == null || pattern.isEmpty() ? null : pattern.toLowerCase(Locale.ROOT);
		String categoryNeedle = category == null || category.isEmpty() ? null : category.toLowerCase(Locale.ROOT);
		List<Map<String, Object>> rows = new ArrayList<>();
		var iterator = program.getDataTypeManager().getAllDataTypes();
		while (iterator.hasNext()) {
			DataType type = iterator.next();
			String path = type.getPathName();
			if (needle != null && !type.getName().toLowerCase(Locale.ROOT).contains(needle)
					&& !path.toLowerCase(Locale.ROOT).contains(needle)) {
				continue;
			}
			if (categoryNeedle != null
					&& !type.getCategoryPath().getPath().toLowerCase(Locale.ROOT).contains(categoryNeedle)) {
				continue;
			}
			rows.add(typeInfo(type));
		}
		return ToolSupport.paged("data_types", rows, offset, limit);
	}

	public Object getTypeSize(Program program, String typeName) {
		DataType type = ToolSupport.dataType(program, typeName);
		return typeInfo(type);
	}

	public Object getStructLayout(Program program, String structName) {
		DataType type = ToolSupport.findType(program.getDataTypeManager(), structName);
		if (type == null) {
			throw McpException.notFound("Data type not found: " + structName);
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("name", type.getName());
		out.put("path", type.getPathName());
		out.put("size", type.getLength());
		List<Map<String, Object>> fields = new ArrayList<>();
		if (type instanceof Composite composite) {
			out.put("description", composite.getDescription());
			DataTypeComponent[] components = composite.getDefinedComponents();
			for (DataTypeComponent component : components) {
				Map<String, Object> field = new LinkedHashMap<>();
				field.put("ordinal", component.getOrdinal());
				field.put("offset", component.getOffset());
				field.put("end_offset", component.getEndOffset());
				field.put("name", component.getFieldName());
				field.put("type", component.getDataType().getDisplayName());
				field.put("size", component.getLength());
				field.put("comment", component.getComment());
				fields.add(field);
			}
		}
		out.put("fields", fields);
		out.put("field_count", fields.size());
		return out;
	}

	public Object getEnumValues(Program program, String enumName) {
		DataType type = ToolSupport.findType(program.getDataTypeManager(), enumName);
		if (!(type instanceof Enum enumType)) {
			throw McpException.invalidParameter("Not an enum: " + enumName);
		}
		List<Map<String, Object>> values = new ArrayList<>();
		String[] names = enumType.getNames();
		long[] numbers = enumType.getValues();
		for (int i = 0; i < names.length; i++) {
			values.add(ToolSupport.map("name", names[i], "value", numbers[i],
				"comment", enumType.getComment(names[i])));
		}
		return ToolSupport.map("name", enumType.getName(), "size", enumType.getLength(),
			"values", values, "count", values.size());
	}

	public Object getValidDataTypes(Program program) {
		List<String> names = new ArrayList<>();
		for (String builtin : new String[] { "byte", "char", "uchar", "short", "ushort", "int",
				"uint", "long", "ulong", "longlong", "ulonglong", "float", "double", "bool",
				"void", "pointer", "string", "unicode", "word", "dword", "qword" }) {
			names.add(builtin);
		}
		var iterator = program.getDataTypeManager().getAllDataTypes();
		while (iterator.hasNext()) {
			DataType type = iterator.next();
			if (!(type instanceof ghidra.program.model.data.BuiltInDataType)) {
				names.add(type.getName());
			}
		}
		names.sort(String::compareTo);
		return ToolSupport.map("data_types", names, "count", names.size());
	}

	public Object createStruct(Program program, String name, String fieldsJson, boolean replacePlaceholder,
			String categoryPath) {
		ToolSupport.require(name, "name");
		List<Field> fields = parseFields(fieldsJson);
		if (fields.isEmpty()) {
			throw McpException.invalidParameter("fields must contain at least one field");
		}
		return write(program, "Create structure " + name, () -> {
			DataTypeManager manager = program.getDataTypeManager();
			CategoryPath category = category(categoryPath);
			DataType existing = manager.getDataType(category, name);
			if (existing == null) {
				existing = ToolSupport.findType(manager, name);
			}
			if (existing != null) {
				if (!replacePlaceholder || existing.getLength() > 1) {
					throw McpException.conflict("Structure '" + name + "' already exists at "
						+ existing.getPathName());
				}
				manager.remove(existing);
			}
			int requiredSize = requiredSize(program, fields);
			StructureDataType structure = new StructureDataType(category, name, requiredSize, manager);
			for (Field field : fields) {
				DataType fieldType = resolveFieldType(program, field.type);
				int length = field.size > 0 ? field.size : fieldType.getLength();
				if (field.offset >= 0) {
					structure.replaceAtOffset(field.offset, fieldType, length, field.name, field.comment);
				}
				else {
					structure.add(fieldType, length, field.name, field.comment);
				}
			}
			DataType created = manager.addDataType(structure, null);
			return ToolSupport.map("name", created.getName(), "path", created.getPathName(),
				"size", created.getLength(), "field_count", fields.size());
		});
	}

	public Object createEnum(Program program, String name, String valuesJson, int size,
			String categoryPath) {
		ToolSupport.require(name, "name");
		Map<String, Long> values = parseValues(valuesJson);
		if (values.isEmpty()) {
			throw McpException.invalidParameter("values must contain at least one member");
		}
		int width = size <= 0 ? 4 : size;
		if (width != 1 && width != 2 && width != 4 && width != 8) {
			throw McpException.invalidParameter("size must be 1, 2, 4, or 8 bytes");
		}
		return write(program, "Create enum " + name, () -> {
			DataTypeManager manager = program.getDataTypeManager();
			DataType existing = manager.getDataType(category(categoryPath), name);
			if (existing != null) {
				throw McpException.conflict("Enum '" + name + "' already exists");
			}
			EnumDataType enumeration = new EnumDataType(category(categoryPath), name, width, manager);
			for (Map.Entry<String, Long> value : values.entrySet()) {
				enumeration.add(value.getKey(), value.getValue());
			}
			DataType created = manager.addDataType(enumeration, null);
			return ToolSupport.map("name", created.getName(), "path", created.getPathName(),
				"size", created.getLength(), "value_count", values.size());
		});
	}

	public Object addStructField(Program program, String structName, String fieldName, String fieldType,
			int offset, String comment) {
		ToolSupport.require(structName, "struct_name");
		ToolSupport.require(fieldName, "field_name");
		ToolSupport.require(fieldType, "field_type");
		return write(program, "Add struct field", () -> {
			Structure structure = structure(program, structName);
			DataType type = resolveFieldType(program, fieldType);
			int length = type.getLength();
			if (offset >= 0) {
				if (structure.getLength() < offset + length) {
					structure.growStructure(offset + length);
				}
				structure.insertAtOffset(offset, type, length, fieldName, comment);
			}
			else {
				structure.add(type, length, fieldName, comment);
			}
			return ToolSupport.map("struct_name", structName, "field_name", fieldName,
				"field_type", type.getDisplayName(), "offset", offset,
				"size", structure.getLength());
		});
	}

	public Object removeStructField(Program program, String structName, String fieldName, int offset) {
		ToolSupport.require(structName, "struct_name");
		return write(program, "Remove struct field", () -> {
			Structure structure = structure(program, structName);
			DataTypeComponent target = null;
			for (DataTypeComponent component : structure.getDefinedComponents()) {
				if (fieldName != null && !fieldName.isEmpty()
						&& fieldName.equals(component.getFieldName())) {
					target = component;
					break;
				}
				if ((fieldName == null || fieldName.isEmpty()) && offset == component.getOffset()) {
					target = component;
					break;
				}
			}
			if (target == null) {
				throw McpException.notFound("Field not found: " + (fieldName != null ? fieldName : offset));
			}
			String removed = target.getFieldName();
			structure.delete(target.getOrdinal());
			return ToolSupport.map("struct_name", structName, "removed", removed,
				"size", structure.getLength());
		});
	}

	public Object modifyStructField(Program program, String structName, String fieldName,
			String newName, String newType, int newOffset, String comment) {
		ToolSupport.require(structName, "struct_name");
		return write(program, "Modify struct field", () -> {
			Structure structure = structure(program, structName);
			DataTypeComponent target = null;
			for (DataTypeComponent component : structure.getDefinedComponents()) {
				if (fieldName != null && fieldName.equals(component.getFieldName())) {
					target = component;
					break;
				}
			}
			if (target == null) {
				throw McpException.notFound("Field not found: " + fieldName);
			}
			String name = newName != null && !newName.isEmpty() ? newName : target.getFieldName();
			DataType type = newType != null && !newType.isEmpty()
					? resolveFieldType(program, newType) : target.getDataType();
			int length = type.getLength();
			if (newOffset >= 0 && newOffset != target.getOffset()) {
				structure.delete(target.getOrdinal());
				if (structure.getLength() < newOffset + length) {
					structure.growStructure(newOffset + length);
				}
				structure.insertAtOffset(newOffset, type, length, name,
					comment != null ? comment : target.getComment());
			}
			else {
				structure.replace(target.getOrdinal(), type, length, name,
					comment != null ? comment : target.getComment());
			}
			return ToolSupport.map("struct_name", structName, "field_name", name,
				"field_type", type.getDisplayName(), "size", structure.getLength());
		});
	}

	public Object resizeStruct(Program program, String structName, int newSize) {
		ToolSupport.require(structName, "struct_name");
		if (newSize < 0) {
			throw McpException.invalidParameter("new_size must be nonnegative");
		}
		return write(program, "Resize struct", () -> {
			Structure structure = structure(program, structName);
			structure.setLength(newSize);
			return ToolSupport.map("struct_name", structName, "size", structure.getLength());
		});
	}

	public Object recreateStruct(Program program, String name, String fieldsJson, String categoryPath) {
		ToolSupport.require(name, "name");
		List<Field> fields = parseFields(fieldsJson);
		return write(program, "Recreate struct " + name, () -> {
			DataTypeManager manager = program.getDataTypeManager();
			DataType existing = ToolSupport.findType(manager, name);
			if (existing != null) {
				manager.remove(existing);
			}
			int requiredSize = requiredSize(program, fields);
			StructureDataType structure = new StructureDataType(category(categoryPath), name, requiredSize,
				manager);
			for (Field field : fields) {
				DataType type = resolveFieldType(program, field.type);
				int length = field.size > 0 ? field.size : type.getLength();
				if (field.offset >= 0) {
					structure.replaceAtOffset(field.offset, type, length, field.name, field.comment);
				}
				else {
					structure.add(type, length, field.name, field.comment);
				}
			}
			DataType created = manager.addDataType(structure, null);
			return ToolSupport.map("name", created.getName(), "size", created.getLength(),
				"field_count", fields.size());
		});
	}

	public Object applyDataType(Program program, String address, String typeName, boolean clearExisting) {
		Address addr = ToolSupport.address(program, address);
		DataType type = ToolSupport.dataType(program, typeName);
		return write(program, "Apply data type", () -> {
			Listing listing = program.getListing();
			int length = type.getLength();
			if (clearExisting && length > 0) {
				listing.clearCodeUnits(addr, addr.add(length - 1L), false);
			}
			Data data = listing.createData(addr, type);
			return ToolSupport.map("address", addr.toString(), "type", type.getDisplayName(),
				"size", data != null ? data.getLength() : type.getLength());
		});
	}

	public Object deleteDataType(Program program, String typeName, boolean force) {
		ToolSupport.require(typeName, "type_name");
		return write(program, "Delete data type", () -> {
			DataTypeManager manager = program.getDataTypeManager();
			DataType type = ToolSupport.findType(manager, typeName);
			if (type == null) {
				throw McpException.notFound("Data type not found: " + typeName);
			}
			// Report references so destructive deletion is visible.
			var users = manager.getDataTypesContaining(type);
			if (!force && !users.isEmpty()) {
				List<String> names = new ArrayList<>();
				for (DataType user : users) {
					names.add(user.getPathName());
				}
				throw McpException.conflict("Type is referenced by " + names + "; pass force=true to delete");
			}
			String path = type.getPathName();
			boolean removed = manager.remove(type);
			return ToolSupport.map("type", path, "deleted", removed, "force", force);
		});
	}

	public Object renameDataType(Program program, String oldName, String newName) {
		ToolSupport.require(oldName, "type_name");
		ToolSupport.require(newName, "new_name");
		return write(program, "Rename data type", () -> {
			DataType type = ToolSupport.findType(program.getDataTypeManager(), oldName);
			if (type == null) {
				throw McpException.notFound("Data type not found: " + oldName);
			}
			String oldPath = type.getPathName();
			type.setName(newName);
			return ToolSupport.map("old_name", oldPath, "new_name", type.getPathName());
		});
	}

	public Object cloneDataType(Program program, String typeName, String newName, String categoryPath) {
		ToolSupport.require(typeName, "type_name");
		ToolSupport.require(newName, "new_name");
		return write(program, "Clone data type", () -> {
			DataTypeManager manager = program.getDataTypeManager();
			DataType type = ToolSupport.findType(manager, typeName);
			if (type == null) {
				throw McpException.notFound("Data type not found: " + typeName);
			}
			DataType copy = type.copy(manager);
			copy.setName(newName);
			DataType created = manager.addDataType(copy, null);
			return ToolSupport.map("source", type.getPathName(), "name", created.getName(),
				"path", created.getPathName(), "size", created.getLength());
		});
	}

	// ---------------------------------------------------------------------------------------

	private static Map<String, Object> typeInfo(DataType type) {
		Map<String, Object> row = new LinkedHashMap<>();
		row.put("name", type.getName());
		row.put("path", type.getPathName());
		row.put("category", type.getCategoryPath().getPath());
		row.put("size", type.getLength());
		row.put("kind", kind(type));
		row.put("description", type.getDescription());
		return row;
	}

	private static String kind(DataType type) {
		if (type instanceof Structure) {
			return "struct";
		}
		if (type instanceof Union) {
			return "union";
		}
		if (type instanceof Enum) {
			return "enum";
		}
		if (type instanceof ghidra.program.model.data.Array) {
			return "array";
		}
		if (type instanceof PointerDataType) {
			return "pointer";
		}
		if (type instanceof ghidra.program.model.data.TypeDef) {
			return "typedef";
		}
		return "data_type";
	}

	private static CategoryPath category(String text) {
		if (text == null || text.isBlank()) {
			return CategoryPath.ROOT;
		}
		return new CategoryPath(text.startsWith("/") ? text : "/" + text);
	}

	private static Structure structure(Program program, String name) {
		DataType type = ToolSupport.findType(program.getDataTypeManager(), name);
		if (!(type instanceof Structure structure)) {
			throw McpException.notFound("Structure not found: " + name);
		}
		return structure;
	}

	private static DataType resolveFieldType(Program program, String name) {
		DataType type = ToolSupport.dataType(program, name);
		if (type == null) {
			throw McpException.notFound("Data type not found: " + name);
		}
		return type;
	}

	private static int requiredSize(Program program, List<Field> fields) {
		int size = 0;
		boolean explicit = false;
		for (Field field : fields) {
			if (field.offset >= 0) {
				explicit = true;
				int length = field.size > 0 ? field.size
						: resolveFieldType(program, field.type).getLength();
				size = Math.max(size, field.offset + length);
			}
		}
		if (explicit) {
			return size;
		}
		for (Field field : fields) {
			size += field.size > 0 ? field.size : resolveFieldType(program, field.type).getLength();
		}
		return size;
	}

	/** A parsed structure field. */
	private record Field(String name, String type, int offset, int size, String comment) {
	}

	private static List<Field> parseFields(String json) {
		List<Field> fields = new ArrayList<>();
		if (json == null || json.isBlank()) {
			return fields;
		}
		JsonElement parsed = JsonParser.parseString(json);
		if (!parsed.isJsonArray()) {
			throw McpException.invalidParameter("fields must be a JSON array");
		}
		for (JsonElement element : parsed.getAsJsonArray()) {
			if (!element.isJsonObject()) {
				continue;
			}
			JsonObject object = element.getAsJsonObject();
			String name = string(object, "name", "field_name", "fieldName");
			String type = string(object, "type", "field_type", "fieldType", "data_type", "dataType");
			if (name == null || type == null) {
				continue;
			}
			int offset = integer(object, -1, "offset", "field_offset", "fieldOffset", "off");
			int size = integer(object, 0, "size", "length");
			fields.add(new Field(name, type, offset, size, string(object, "comment")));
		}
		return fields;
	}

	private static Map<String, Long> parseValues(String json) {
		Map<String, Long> values = new LinkedHashMap<>();
		if (json == null || json.isBlank()) {
			return values;
		}
		JsonElement parsed = JsonParser.parseString(json);
		if (parsed.isJsonObject()) {
			for (Map.Entry<String, JsonElement> entry : parsed.getAsJsonObject().entrySet()) {
				values.put(entry.getKey(), number(entry.getValue()));
			}
		}
		else if (parsed.isJsonArray()) {
			for (JsonElement element : parsed.getAsJsonArray()) {
				JsonObject object = element.getAsJsonObject();
				values.put(string(object, "name"), number(object.get("value")));
			}
		}
		else {
			throw McpException.invalidParameter("values must be a JSON object or array");
		}
		return values;
	}

	private static long number(JsonElement element) {
		if (element == null || element.isJsonNull()) {
			throw McpException.invalidParameter("enum value is missing");
		}
		if (element.getAsJsonPrimitive().isNumber()) {
			return element.getAsLong();
		}
		String text = element.getAsString().trim();
		if (text.startsWith("0x") || text.startsWith("0X")) {
			return Long.parseLong(text.substring(2), 16);
		}
		if (text.startsWith("-0x") || text.startsWith("-0X")) {
			return -Long.parseLong(text.substring(3), 16);
		}
		return Long.parseLong(text);
	}

	private static int integer(JsonObject object, int fallback, String... keys) {
		for (String key : keys) {
			if (object.has(key) && !object.get(key).isJsonNull()) {
				JsonElement value = object.get(key);
				if (value.getAsJsonPrimitive().isNumber()) {
					return value.getAsInt();
				}
				String text = value.getAsString().trim();
				if (text.startsWith("0x") || text.startsWith("0X")) {
					return Integer.parseInt(text.substring(2), 16);
				}
				return Integer.parseInt(text);
			}
		}
		return fallback;
	}

	private static String string(JsonObject object, String... keys) {
		for (String key : keys) {
			if (key != null && object.has(key) && !object.get(key).isJsonNull()) {
				return object.get(key).getAsString();
			}
		}
		return null;
	}
}
