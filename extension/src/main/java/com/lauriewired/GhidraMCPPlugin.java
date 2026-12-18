package com.lauriewired;

import java.io.IOException;

import com.lauriewired.ghidramcp.gui.GuiProgramProvider;
import com.lauriewired.ghidramcp.gui.QuietAnalysis;
import com.lauriewired.ghidramcp.http.BackendHttpServer;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.framework.options.Options;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.util.Msg;

@PluginInfo(
	status = PluginStatus.RELEASED,
	packageName = ghidra.app.DeveloperPluginPackage.NAME,
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "GhidraMCP backend",
	description = "Serves the current program to the ghidra-mcp MCP server over an HTTP backend " +
		"listening on all interfaces (0.0.0.0). Port configurable via Tool Options."
)
public class GhidraMCPPlugin extends Plugin {

	private static final String OPTION_CATEGORY_NAME = QuietAnalysis.OPTION_CATEGORY;
	private static final String PORT_OPTION_NAME = "Server Port";
	private static final int DEFAULT_PORT = 8080;

	private BackendHttpServer backend;

	public GhidraMCPPlugin(PluginTool tool) {
		super(tool);
		Options options = tool.getOptions(OPTION_CATEGORY_NAME);
		options.registerOption(PORT_OPTION_NAME, DEFAULT_PORT, null,
			"The port the GhidraMCP backend listens on (all interfaces, 0.0.0.0). Requires " +
				"Ghidra restart or plugin reload to take effect after changing.");
		options.registerOption(QuietAnalysis.OPTION_NAME, true, null,
			"Suppress Ghidra's modal Auto Analysis Summary dialog after MCP-triggered edits. " +
				"Analysis messages are still written to the Ghidra log.");
	}

	@Override
	protected void init() {
		super.init();
		Options options = tool.getOptions(OPTION_CATEGORY_NAME);
		int port = options.getInt(PORT_OPTION_NAME, DEFAULT_PORT);
		backend = new BackendHttpServer(new GuiProgramProvider(tool));
		try {
			backend.start(port);
		}
		catch (IOException e) {
			Msg.error(this, "Could not start the GhidraMCP backend on 0.0.0.0:" + port +
				". Is the port in use (for example by another CodeBrowser window)?", e);
		}
	}

	@Override
	protected void dispose() {
		if (backend != null) {
			backend.stop();
			backend = null;
		}
		super.dispose();
	}
}
