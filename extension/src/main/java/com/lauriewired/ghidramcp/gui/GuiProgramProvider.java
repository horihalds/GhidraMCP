package com.lauriewired.ghidramcp.gui;

import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import javax.swing.SwingUtilities;

import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;

import ghidra.app.plugin.core.reloc.RelocationFixupCommand;
import ghidra.app.plugin.core.reloc.RelocationFixupHandler;
import ghidra.app.plugin.core.reloc.RelocationFixupPlugin;
import ghidra.app.services.CodeViewerService;
import ghidra.app.services.DataTypeManagerService;
import ghidra.app.services.DataTypeQueryService;
import ghidra.app.services.ProgramManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

/**
 * Targets the program that is active in the Ghidra tool. Writes run on the Swing thread.
 */
public class GuiProgramProvider implements ProgramProvider {

	private final PluginTool tool;
	private final QuietAnalysis quietAnalysis;

	public GuiProgramProvider(PluginTool tool) {
		this.tool = tool;
		this.quietAnalysis = new QuietAnalysis(tool);
	}

	@Override
	public Program getProgram() {
		ProgramManager pm = tool.getService(ProgramManager.class);
		return pm != null ? pm.getCurrentProgram() : null;
	}

	@Override
	public String mode() {
		return "gui";
	}

	@Override
	public Set<String> capabilities() {
		return Set.of(CAP_GUI_CONTEXT);
	}

	@Override
	public Address getCurrentAddress() {
		CodeViewerService service = tool.getService(CodeViewerService.class);
		if (service == null) {
			throw McpException.unsupported("Code viewer service not available");
		}
		ProgramLocation location = service.getCurrentLocation();
		if (location == null || location.getAddress() == null) {
			throw McpException.notFound("No current location in the listing");
		}
		return location.getAddress();
	}

	@Override
	public List<Program> getOpenPrograms() {
		ProgramManager manager = tool.getService(ProgramManager.class);
		return manager != null ? Arrays.asList(manager.getAllOpenPrograms()) : List.of();
	}

	@Override
	public void setCurrentProgram(Program program) {
		ProgramManager manager = tool.getService(ProgramManager.class);
		if (manager == null) {
			throw McpException.unsupported("Program manager service not available");
		}
		manager.setCurrentProgram(program);
	}

	@Override
	public void closeProgram(Program program) {
		ProgramManager manager = tool.getService(ProgramManager.class);
		if (manager == null) {
			throw McpException.unsupported("Program manager service not available");
		}
		// MCP close must not block on a GUI save prompt; callers save explicitly first.
		manager.closeProgram(program, true);
	}

	@Override
	public void setImageBase(Program program, Address base) throws Exception {
		Address oldBase = program.getImageBase();
		RelocationFixupPlugin fixupPlugin = findRelocationFixupPlugin();
		if (fixupPlugin != null) {
			// Keep the plugin's background command from raising the tool after the write.
			program.removeListener(fixupPlugin);
		}
		try {
			program.setImageBase(base, true);
		}
		finally {
			if (fixupPlugin != null) {
				program.addListener(fixupPlugin);
			}
		}
		if (!oldBase.equals(base)) {
			runRelocationFixups(program, oldBase, base);
		}
	}

	private RelocationFixupPlugin findRelocationFixupPlugin() {
		for (var plugin : tool.getManagedPlugins()) {
			if (plugin instanceof RelocationFixupPlugin fixupPlugin) {
				return fixupPlugin;
			}
		}
		return null;
	}

	private void runRelocationFixups(Program program, Address oldBase, Address newBase)
			throws Exception {
		RelocationFixupHandler handler = null;
		for (RelocationFixupHandler candidate : ClassSearcher
				.getInstances(RelocationFixupHandler.class)) {
			if (candidate.handlesProgram(program)) {
				handler = candidate;
				break;
			}
		}
		new RelocationFixupCommand(handler, oldBase, newBase).applyTo(program,
			TaskMonitor.DUMMY);
	}

	@Override
	public DataTypeQueryService getDataTypeService() {
		return tool.getService(DataTypeManagerService.class);
	}

	@Override
	public <T> T runWrite(Supplier<T> action) {
		if (SwingUtilities.isEventDispatchThread()) {
			quietAnalysis.prepare(getProgram());
			return action.get();
		}
		AtomicReference<T> result = new AtomicReference<>();
		AtomicReference<RuntimeException> failure = new AtomicReference<>();
		try {
			SwingUtilities.invokeAndWait(() -> {
				try {
					quietAnalysis.prepare(getProgram());
					result.set(action.get());
				}
				catch (RuntimeException e) {
					failure.set(e);
				}
			});
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw McpException.failed("Interrupted while waiting for the Swing thread", e);
		}
		catch (InvocationTargetException e) {
			throw McpException.failed("Write failed on the Swing thread: " + e.getCause(), e);
		}
		if (failure.get() != null) {
			throw failure.get();
		}
		return result.get();
	}
}
