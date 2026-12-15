package com.lauriewired.ghidramcp.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.UnionDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/**
 * Reference-compatible data type tools.
 */
public class DataTypeToolService {

	/** Bound on the data-item scan used to find composite-nested references. */
	private static final int MAX_DATATYPE_REFERENCE_SCAN = 50_000;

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
		DataTypeManager manager = program.getDataTypeManager();
		CategoryPath category = category(categoryPath);
		DataType existing = manager.getDataType(category, name);
		if (existing == null) {
			existing = ToolSupport.findType(manager, name);
		}
		// Refuse an existing type and invalid field types before opening a transaction. A
		// rolled-back transaction can leave a deferred undo that later reverts a committed edit.
		if (existing != null && (!replacePlaceholder || existing.getLength() > 1)) {
			throw McpException.conflict("Structure '" + name + "' already exists at "
				+ existing.getPathName());
		}
		validateFieldTypes(program, fields);
		DataType placeholder = existing;
		return write(program, "Create structure " + name, () -> {
			if (placeholder != null) {
				manager.remove(placeholder);
			}
			StructureDataType structure = new StructureDataType(category, name, 0, manager);
			populateStructure(program, structure, fields);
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
		CategoryPath category = category(categoryPath);
		DataTypeManager manager = program.getDataTypeManager();
		// Refuse an existing enum before opening a transaction.
		DataType existing = manager.getDataType(category, name);
		if (existing != null) {
			throw McpException.conflict("Enum '" + name + "' already exists");
		}
		return write(program, "Create enum " + name, () -> {
			EnumDataType enumeration = new EnumDataType(category, name, width, manager);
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
		// Resolve the structure and field type before opening a transaction.
		Structure structure = structure(program, structName);
		DataType type = resolveFieldType(program, fieldType);
		return write(program, "Add struct field", () -> {
			int length = type.getLength();
			if (offset >= 0) {
				if (structure.getLength() < offset) {
					structure.setLength(offset);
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
		// Resolve the field before opening a transaction.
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
		DataTypeComponent field = target;
		return write(program, "Remove struct field", () -> {
			String removed = field.getFieldName();
			structure.delete(field.getOrdinal());
			return ToolSupport.map("struct_name", structName, "removed", removed,
				"size", structure.getLength());
		});
	}

	public Object modifyStructField(Program program, String structName, String fieldName,
			String newName, String newType, int newOffset, String comment) {
		ToolSupport.require(structName, "struct_name");
		// Resolve the structure, field, and replacement type before opening a transaction.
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
		DataType type = newType != null && !newType.isEmpty()
				? resolveFieldType(program, newType) : target.getDataType();
		String name = newName != null && !newName.isEmpty() ? newName : target.getFieldName();
		DataTypeComponent field = target;
		return write(program, "Modify struct field", () -> {
			int length = type.getLength();
			if (newOffset >= 0 && newOffset != field.getOffset()) {
				structure.delete(field.getOrdinal());
				if (structure.getLength() < newOffset) {
					structure.setLength(newOffset);
				}
				structure.insertAtOffset(newOffset, type, length, name,
					comment != null ? comment : field.getComment());
			}
			else {
				structure.replace(field.getOrdinal(), type, length, name,
					comment != null ? comment : field.getComment());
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
		// Resolve the structure before opening a transaction.
		Structure structure = structure(program, structName);
		return write(program, "Resize struct", () -> {
			structure.setLength(newSize);
			return ToolSupport.map("struct_name", structName, "size", structure.getLength());
		});
	}

	public Object recreateStruct(Program program, String name, String fieldsJson, String categoryPath) {
		ToolSupport.require(name, "name");
		List<Field> fields = parseFields(fieldsJson);
		// Validate the field types before removing/replacing the existing type in a transaction.
		validateFieldTypes(program, fields);
		return write(program, "Recreate struct " + name, () -> {
			DataTypeManager manager = program.getDataTypeManager();
			DataType existing = ToolSupport.findType(manager, name);
			if (existing != null) {
				manager.remove(existing);
			}
			StructureDataType structure = new StructureDataType(category(categoryPath), name, 0, manager);
			populateStructure(program, structure, fields);
			DataType created = manager.addDataType(structure, null);
			return ToolSupport.map("name", created.getName(), "size", created.getLength(),
				"field_count", fields.size());
		});
	}

	public Object applyDataType(Program program, String address, String typeName, boolean clearExisting) {
		ToolSupport.require(typeName, "type_name");
		Address addr = ToolSupport.address(program, address);
		DataType type = ToolSupport.dataType(program, typeName);
		Listing listing = program.getListing();
		int length = type.getLength();
		if (length == 0) {
			throw McpException.invalidParameter(
				"Data type " + type.getDisplayName() + " has zero length");
		}
		Address end = dataEnd(addr, length, type);
		if (length > 0) {
			// Refuse expected conflicts before opening a transaction. Ending a transaction with
			// rollback can leave a deferred undo that later reverts a committed edit, so an
			// expected refusal must not reach the transactional mutation path.
			if (!program.getMemory().contains(addr, end)) {
				throw McpException.failed("Cannot apply " + type.getDisplayName() + " at " + addr
					+ ": insufficient memory for " + length + " bytes");
			}
			if (!clearExisting) {
				CodeUnit conflict = firstCodeUnit(listing, addr, end);
				if (conflict != null) {
					throw McpException.failed("Cannot apply " + type.getDisplayName() + " at " + addr
						+ ": conflicting code unit exists at " + conflict.getMinAddress() + " to "
						+ conflict.getMaxAddress() + "; pass clear_existing=true to replace it");
				}
			}
		}
		return write(program, "Apply data type", () -> {
			Data previous = listing.getDataContaining(addr);
			if (clearExisting) {
				// A code unit is atomic: replacing part of an existing item requires clearing the
				// whole item, not just the range covered by the new type.
				Address clearStart = addr;
				Address clearEnd = end;
				CodeUnit containing = previous;
				if (containing == null) {
					containing = listing.getCodeUnitContaining(addr);
				}
				if (containing != null) {
					clearStart = Address.min(clearStart, containing.getMinAddress());
					clearEnd = Address.max(clearEnd, containing.getMaxAddress());
				}
				listing.clearCodeUnits(clearStart, clearEnd, false);
			}
			Data data;
			try {
				data = listing.createData(addr, type);
			}
			catch (CodeUnitInsertionException e) {
				throw McpException.failed("Cannot apply " + type.getDisplayName() + " at " + addr
					+ ": " + e.getMessage(), e);
			}
			if (data == null) {
				throw McpException.failed("Failed to create data of type " + type.getDisplayName()
					+ " at " + addr);
			}
			Map<String, Object> result = new LinkedHashMap<>();
			result.put("address", addr.toString());
			result.put("type", data.getDataType().getDisplayName());
			result.put("size", data.getLength());
			if (previous != null) {
				result.put("previous_type", previous.getDataType().getDisplayName());
				result.put("previous_size", previous.getLength());
			}
			result.put("cleared", clearExisting);
			return result;
		});
	}

	public Object deleteDataType(Program program, String typeName, boolean force) {
		ToolSupport.require(typeName, "type_name");
		DataTypeManager manager = program.getDataTypeManager();
		DataType type = ToolSupport.findType(manager, typeName);
		if (type == null) {
			throw McpException.notFound("Data type not found: " + typeName);
		}
		String path = type.getPathName();
		// Report references so destructive deletion is visible.
		List<String> typeReferences = new ArrayList<>();
		for (DataType user : manager.getDataTypesContaining(type)) {
			typeReferences.add(user.getPathName());
		}
		// Index the types that reference the target so data-item checks are a cheap path
		// lookup instead of a recursive walk for every defined item.
		Set<String> referencingPaths = referencingTypePaths(manager, type);
		List<DataRange> dataReferences = new ArrayList<>();
		int scanned = 0;
		boolean scanTruncated = false;
		DataIterator data = program.getListing().getDefinedData(true);
		while (data.hasNext()) {
			if (scanned >= MAX_DATATYPE_REFERENCE_SCAN) {
				scanTruncated = true;
				break;
			}
			Data item = data.next();
			scanned++;
			if (dataReferencesType(item, type, referencingPaths)) {
				dataReferences.add(new DataRange(item.getMinAddress(), item.getMaxAddress()));
				if (!force) {
					break;
				}
			}
		}
		List<String> references = new ArrayList<>(typeReferences);
		for (DataRange range : dataReferences) {
			references.add(range.min().toString());
		}
		// Refuse expected deletions before opening a transaction. A rolled-back transaction can
		// leave a deferred undo that later reverts a committed edit (and revive the type), so a
		// non-forced refusal must never reach the transactional mutation path.
		if (!force && !references.isEmpty()) {
			throw McpException.typeInUse("Type is referenced by " + references
				+ "; pass force=true to delete");
		}
		if (!force && scanTruncated) {
			throw McpException.failed("Stopped after scanning " + MAX_DATATYPE_REFERENCE_SCAN
				+ " data items; cannot confirm the type is unreferenced. Pass force=true to "
				+ "delete it anyway");
		}
		int scannedData = scanned;
		boolean truncated = scanTruncated;
		return write(program, "Delete data type", () -> {
			// Re-resolve the type inside the transaction; only mutations are transactional.
			DataType current = ToolSupport.findType(manager, path);
			if (current == null) {
				throw McpException.notFound("Data type not found: " + typeName);
			}
			// Clear composite data items that nest the type. Clearing them also prevents the
			// type from reappearing when a later apply_data_type resolves the stale reference.
			List<String> cleared = new ArrayList<>();
			if (force) {
				Listing listing = program.getListing();
				for (DataRange range : dataReferences) {
					listing.clearCodeUnits(range.min(), range.max(), false);
					cleared.add(range.min().toString());
				}
			}
			boolean removed = manager.remove(current);
			if (!removed) {
				throw McpException.failed("Data type '" + path + "' could not be removed");
			}
			DataType remaining = ToolSupport.findType(manager, path);
			if (remaining != null || manager.contains(current)) {
				throw McpException.failed("Data type '" + path
					+ "' is still reachable after deletion; references remain");
			}
			Map<String, Object> result = new LinkedHashMap<>();
			result.put("type", path);
			result.put("deleted", true);
			result.put("force", force);
			result.put("references", references);
			result.put("cleared_data", cleared);
			result.put("cleared_count", cleared.size());
			result.put("referencing_types", typeReferences);
			result.put("scanned_data", scannedData);
			result.put("scan_limit", MAX_DATATYPE_REFERENCE_SCAN);
			result.put("scan_truncated", truncated);
			return result;
		});
	}

	/**
	 * Returns the target path plus every managed type that references it directly or through
	 * composite fields, arrays, or pointers.
	 */
	private static Set<String> referencingTypePaths(DataTypeManager manager, DataType target) {
		Set<String> paths = new HashSet<>();
		paths.add(target.getPathName());
		var iterator = manager.getAllDataTypes();
		while (iterator.hasNext()) {
			DataType candidate = iterator.next();
			if (candidate.getPathName().equals(target.getPathName())) {
				continue;
			}
			if (typeUsesType(candidate, target, identitySet())) {
				paths.add(candidate.getPathName());
			}
		}
		return paths;
	}

	/** Returns the last address covered by a type, or the start address for dynamic types. */
	private static Address dataEnd(Address start, int length, DataType type) {
		if (length <= 0) {
			return start;
		}
		try {
			return start.addNoWrap(length - 1L);
		}
		catch (AddressOverflowException e) {
			throw McpException.invalidParameter("Data type " + type.getDisplayName()
				+ " extends beyond the address space at " + start);
		}
	}

	/**
	 * Returns the first defined code unit that overlaps {@code start..end}, or null when the
	 * range is undefined. Used to refuse a non-clearing apply before a transaction is opened.
	 */
	private static CodeUnit firstCodeUnit(Listing listing, Address start, Address end) {
		CodeUnit containing = listing.getCodeUnitContaining(start);
		if (containing != null) {
			return containing;
		}
		CodeUnitIterator iterator = listing.getCodeUnits(new AddressSet(start, end), true);
		return iterator.hasNext() ? iterator.next() : null;
	}

	/** Fast reference check using the type index, with a walk for dynamic pointer/array types. */
	private static boolean dataReferencesType(Data data, DataType target, Set<String> referencingPaths) {
		DataType candidate = data.getDataType();
		if (candidate == null) {
			return false;
		}
		if (referencingPaths.contains(candidate.getPathName())) {
			return true;
		}
		if (candidate instanceof Pointer || candidate instanceof Array
				|| candidate instanceof TypeDef) {
			return typeUsesType(candidate, target, identitySet());
		}
		return false;
	}

	public Object renameDataType(Program program, String oldName, String newName) {
		ToolSupport.require(oldName, "type_name");
		ToolSupport.require(newName, "new_name");
		// Resolve the type and refuse a duplicate name before opening a transaction.
		DataTypeManager manager = program.getDataTypeManager();
		DataType type = ToolSupport.findType(manager, oldName);
		if (type == null) {
			throw McpException.notFound("Data type not found: " + oldName);
		}
		if (!newName.equals(type.getName())) {
			DataType duplicate = manager.getDataType(type.getCategoryPath(), newName);
			if (duplicate != null && !duplicate.equals(type)) {
				throw McpException.conflict("Data type '" + newName + "' already exists at "
					+ duplicate.getPathName());
			}
		}
		return write(program, "Rename data type", () -> {
			String oldPath = type.getPathName();
			type.setName(newName);
			return ToolSupport.map("old_name", oldPath, "new_name", type.getPathName());
		});
	}

	public Object cloneDataType(Program program, String typeName, String newName, String categoryPath) {
		ToolSupport.require(typeName, "type_name");
		ToolSupport.require(newName, "new_name");
		// Resolve the source type before opening a transaction.
		DataTypeManager manager = program.getDataTypeManager();
		DataType type = ToolSupport.findType(manager, typeName);
		if (type == null) {
			throw McpException.notFound("Data type not found: " + typeName);
		}
		return write(program, "Clone data type", () -> {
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

	/** Resolves every field type so an unknown type is refused before a transaction opens. */
	private static void validateFieldTypes(Program program, List<Field> fields) {
		for (Field field : fields) {
			resolveFieldType(program, field.type);
		}
	}

	private static void populateStructure(Program program, StructureDataType structure,
			List<Field> fields) {
		int next = 0;
		for (Field field : fields) {
			DataType fieldType = resolveFieldType(program, field.type);
			int length = field.size > 0 ? field.size : fieldType.getLength();
			int offset = field.offset >= 0 ? field.offset : next;
			// getLength() reports 1 for a not-yet-defined structure whose internal length is 0,
			// so an empty structure must be sized explicitly before the first replaceAtOffset.
			int required = Math.max(offset + length, offset + 1);
			if (structure.isZeroLength() || structure.getLength() < required) {
				structure.setLength(required);
			}
			structure.replaceAtOffset(offset, fieldType, length, field.name, field.comment);
			next = Math.max(next, offset + length);
		}
	}

	/**
	 * Returns true when {@code candidate} is the target type or references it through a pointer,
	 * array, typedef, or composite field. Cycles are pruned with an identity set.
	 */
	private static boolean typeUsesType(DataType candidate, DataType target, Set<DataType> visited) {
		if (candidate == null || target == null) {
			return false;
		}
		if (candidate.isEquivalent(target) || candidate.getPathName().equals(target.getPathName())) {
			return true;
		}
		if (!visited.add(candidate)) {
			return false;
		}
		if (candidate instanceof Pointer pointer) {
			return typeUsesType(pointer.getDataType(), target, visited);
		}
		if (candidate instanceof Array array) {
			return typeUsesType(array.getDataType(), target, visited);
		}
		if (candidate instanceof TypeDef typeDef) {
			return typeUsesType(typeDef.getDataType(), target, visited);
		}
		if (candidate instanceof Composite composite) {
			for (DataTypeComponent component : composite.getDefinedComponents()) {
				if (typeUsesType(component.getDataType(), target, visited)) {
					return true;
				}
			}
		}
		return false;
	}

	private static Set<DataType> identitySet() {
		return Collections.newSetFromMap(new IdentityHashMap<>());
	}

	/** A parsed structure field. */
	private record Field(String name, String type, int offset, int size, String comment) {
	}

	/** A data item range recorded during reference validation and cleared inside a transaction. */
	private record DataRange(Address min, Address max) {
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
