package com.lauriewired.ghidramcp.core;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/**
 * Reference-compatible program-management tools.
 */
public class ProgramToolService {

	private final ProgramProvider provider;

	public ProgramToolService(ProgramProvider provider) {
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

	public Object saveProgram(Program program, String comment) {
		return provider.runWrite(() -> {
			try {
				program.save(comment == null || comment.isEmpty() ? "Saved by ghidra-mcp" : comment,
					TaskMonitor.DUMMY);
				return ToolSupport.map("name", program.getName(),
					"path", program.getDomainFile() != null ? program.getDomainFile().getPathname() : null,
					"saved", true);
			}
			catch (Exception e) {
				throw McpException.failed("Save failed: " + e.getMessage(), e);
			}
		});
	}

	public Object saveAllPrograms(String comment) {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Program program : provider.getOpenPrograms()) {
			try {
				program.save(comment == null || comment.isEmpty() ? "Saved by ghidra-mcp" : comment,
					TaskMonitor.DUMMY);
				rows.add(ToolSupport.map("name", program.getName(), "saved", true));
			}
			catch (Exception e) {
				rows.add(ToolSupport.map("name", program.getName(), "saved", false,
					"error", e.getMessage()));
			}
		}
		return ToolSupport.map("programs", rows, "count", rows.size());
	}

	public Object listOpenPrograms(Program current) {
		List<Map<String, Object>> rows = new ArrayList<>();
		for (Program program : provider.getOpenPrograms()) {
			rows.add(ToolSupport.map("name", program.getName(),
				"path", program.getDomainFile() != null ? program.getDomainFile().getPathname() : null,
				"executable_path", program.getExecutablePath(),
				"language", program.getLanguageID().toString(),
				"current", current != null && current.equals(program)));
		}
		return ToolSupport.map("programs", rows, "count", rows.size(),
			"current", current != null ? current.getName() : null);
	}

	public Object switchProgram(String name, String path) {
		ToolSupport.require(name != null && !name.isEmpty() ? name : path, "program");
		for (Program program : provider.getOpenPrograms()) {
			String programPath = program.getDomainFile() != null ? program.getDomainFile().getPathname() : null;
			if ((name != null && !name.isEmpty() && program.getName().equals(name))
					|| (path != null && !path.isEmpty() && programPath != null
						&& programPath.equals(path))) {
				provider.setCurrentProgram(program);
				return ToolSupport.map("switched", true, "name", program.getName(),
					"path", programPath);
			}
		}
		throw McpException.notFound("No open program named '" + name + "'");
	}

	public Object closeProgram(Program program, String name, String path) {
		Program target = resolve(program, name, path);
		boolean hadChanges = target.isChanged();
		provider.closeProgram(target);
		return ToolSupport.map("closed", true, "name", target.getName(),
			"unsaved_changes_discarded", hadChanges);
	}

	public Object reanalyze(Program program) {
		return provider.runWrite(() -> {
			try {
				AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
				// Schedule the full analyzer set so this is a real re-analysis, not just a
				// drain of already-queued changes.
				manager.reAnalyzeAll(null);
				manager.startAnalysis(TaskMonitor.DUMMY);
				return ToolSupport.map("name", program.getName(), "started", true,
					"full_reanalysis", true, "analyzing", manager.isAnalyzing());
			}
			catch (Exception e) {
				throw McpException.failed("Analysis failed: " + e.getMessage(), e);
			}
		});
	}

	public Object analysisStatus(Program program) {
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
		return ToolSupport.map("name", program.getName(), "analyzing", manager.isAnalyzing(),
			"message_log", manager.getMessageLog() != null
					? manager.getMessageLog().toString() : null);
	}

	public Object listBookmarks(Program program, String type, String category, int offset, int limit) {
		BookmarkManager manager = program.getBookmarkManager();
		List<Map<String, Object>> rows = new ArrayList<>();
		var iterator = type != null && !type.isEmpty()
				? manager.getBookmarksIterator(type) : manager.getBookmarksIterator();
		while (iterator.hasNext()) {
			Bookmark bookmark = iterator.next();
			if (category != null && !category.isEmpty()
					&& !category.equals(bookmark.getCategory())) {
				continue;
			}
			rows.add(bookmark(bookmark));
		}
		return ToolSupport.paged("bookmarks", rows, offset, limit);
	}

	public Object setBookmark(Program program, String address, String type, String category,
			String comment) {
		Address addr = ToolSupport.address(program, address);
		String bookmarkType = type == null || type.isEmpty() ? "Note" : type;
		String bookmarkCategory = category == null || category.isEmpty() ? "" : category;
		return write(program, "Set bookmark", () -> {
			BookmarkManager manager = program.getBookmarkManager();
			if (manager.getBookmarkType(bookmarkType) == null) {
				manager.defineType(bookmarkType, null, null, 0);
			}
			Bookmark bookmark = manager.setBookmark(addr, bookmarkType,
				bookmarkCategory, comment == null ? "" : comment);
			return bookmark(bookmark);
		});
	}

	public Object deleteBookmark(Program program, String address, String type, String category) {
		Address addr = ToolSupport.address(program, address);
		return write(program, "Delete bookmark", () -> {
			BookmarkManager manager = program.getBookmarkManager();
			int removed = 0;
			for (Bookmark bookmark : manager.getBookmarks(addr)) {
				if (type != null && !type.isEmpty() && !type.equals(bookmark.getTypeString())) {
					continue;
				}
				if (category != null && !category.isEmpty()
						&& !category.equals(bookmark.getCategory())) {
					continue;
				}
				manager.removeBookmark(bookmark);
				removed++;
			}
			return ToolSupport.map("address", addr.toString(), "removed", removed);
		});
	}

	public Object createMemoryBlock(Program program, String name, String address, long size,
			boolean read, boolean write, boolean execute, String bytesHex, boolean overlay) {
		Address start = ToolSupport.address(program, address);
		ToolSupport.require(name, "name");
		if (size <= 0) {
			throw McpException.invalidParameter("size must be greater than zero");
		}
		// Validate the name, range, and byte payload before opening a transaction.
		if (program.getMemory().getBlock(name) != null) {
			throw McpException.conflict("Memory block '" + name + "' already exists");
		}
		Address end;
		try {
			end = start.addNoWrap(size - 1L);
		}
		catch (AddressOverflowException e) {
			throw McpException.invalidParameter("Block of size " + size
				+ " extends beyond the address space at " + start);
		}
		if (!overlay && program.getMemory().intersects(start, end)) {
			throw McpException.conflict("Address range " + start + " to " + end
				+ " overlaps existing memory");
		}
		byte[] bytes = parseBytes(bytesHex);
		return write(program, "Create memory block", () -> {
			MemoryBlock block;
			if (bytes != null && bytes.length > 0) {
				block = program.getMemory().createInitializedBlock(name, start,
					new ByteArrayInputStream(bytes), size, TaskMonitor.DUMMY, overlay);
			}
			else {
				block = program.getMemory().createInitializedBlock(name, start, size, (byte) 0,
					TaskMonitor.DUMMY, overlay);
			}
			block.setPermissions(read, write, execute);
			return blockInfo(block);
		});
	}

	public Object deleteMemoryBlock(Program program, String name) {
		ToolSupport.require(name, "name");
		// Resolve the block before opening a transaction.
		MemoryBlock block = program.getMemory().getBlock(name);
		if (block == null) {
			throw McpException.notFound("Memory block not found: " + name);
		}
		return write(program, "Delete memory block", () -> {
			Map<String, Object> info = new LinkedHashMap<>(blockInfo(block));
			program.getMemory().removeBlock(block, TaskMonitor.DUMMY);
			if (program.getMemory().getBlock(name) != null) {
				throw McpException.failed("Memory block '" + name + "' could not be removed");
			}
			info.put("deleted", true);
			return info;
		});
	}

	public Object setMemoryBlock(Program program, String name, String newName, boolean read,
			boolean write, boolean execute, String comment) {
		ToolSupport.require(name, "name");
		// Resolve the block before opening a transaction.
		MemoryBlock block = program.getMemory().getBlock(name);
		if (block == null) {
			throw McpException.notFound("Memory block not found: " + name);
		}
		return write(program, "Set memory block", () -> {
			if (newName != null && !newName.isEmpty()) {
				block.setName(newName);
			}
			block.setPermissions(read, write, execute);
			if (comment != null) {
				block.setComment(comment);
			}
			return blockInfo(block);
		});
	}

	public Object setImageBase(Program program, String address) {
		Address base = ToolSupport.address(program, address);
		return write(program, "Set image base", () -> {
			Address previous = program.getImageBase();
			provider.setImageBase(program, base);
			return ToolSupport.map("previous", previous.toString(),
				"image_base", program.getImageBase().toString());
		});
	}

	private Program resolve(Program current, String name, String path) {
		if ((name == null || name.isEmpty()) && (path == null || path.isEmpty())) {
			if (current == null) {
				throw McpException.noProgram();
			}
			return current;
		}
		for (Program program : provider.getOpenPrograms()) {
			String programPath = program.getDomainFile() != null ? program.getDomainFile().getPathname() : null;
			if ((name != null && !name.isEmpty() && program.getName().equals(name))
					|| (path != null && !path.isEmpty() && programPath != null
						&& programPath.equals(path))) {
				return program;
			}
		}
		throw McpException.notFound("No open program named '" + name + "'");
	}

	private static Map<String, Object> bookmark(Bookmark bookmark) {
		return ToolSupport.map("id", bookmark.getId(),
			"address", bookmark.getAddress().toString(),
			"type", bookmark.getTypeString(),
			"category", bookmark.getCategory(),
			"comment", bookmark.getComment());
	}

	private static Map<String, Object> blockInfo(MemoryBlock block) {
		return ToolSupport.map("name", block.getName(),
			"start", block.getStart().toString(),
			"end", block.getEnd().toString(),
			"qualified_start", ToolSupport.qualifiedAddress(block.getStart()),
			"qualified_end", ToolSupport.qualifiedAddress(block.getEnd()),
			"address_space", block.getStart().getAddressSpace().getName(),
			"size", block.getSize(),
			"read", block.isRead(),
			"write", block.isWrite(),
			"execute", block.isExecute(),
			"initialized", block.isInitialized(),
			"overlay", block.isOverlay());
	}

	private static byte[] parseBytes(String text) {
		if (text == null || text.isBlank()) {
			return null;
		}
		String cleaned = text.replaceAll("\\s+", "").replace("0x", "").replace("\\x", "");
		if (cleaned.length() % 2 != 0) {
			throw McpException.invalidParameter("bytes must be an even number of hex digits");
		}
		byte[] bytes = new byte[cleaned.length() / 2];
		for (int i = 0; i < bytes.length; i++) {
			try {
				bytes[i] = (byte) Integer.parseInt(cleaned.substring(i * 2, i * 2 + 2), 16);
			}
			catch (NumberFormatException e) {
				throw McpException.invalidParameter("bytes must be hexadecimal digits");
			}
		}
		return bytes;
	}
}
