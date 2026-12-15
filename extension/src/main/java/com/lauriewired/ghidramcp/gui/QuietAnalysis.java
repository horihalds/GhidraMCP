package com.lauriewired.ghidramcp.gui;

import java.awt.Component;
import java.util.concurrent.TimeUnit;

import docking.DockingErrorDisplay;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.AutoAnalysisManagerListener;
import ghidra.app.plugin.core.analysis.AutoAnalysisPlugin;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.util.ErrorDisplay;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

/**
 * Suppresses modal Ghidra dialogs that follow MCP edits.
 *
 * Ghidra runs auto-analysis after program changes. If an analyzer logs a warning or error,
 * AutoAnalysisPlugin shows a modal "Auto Analysis Summary" dialog, which can bring the
 * CodeBrowser to the front. Other MCP writes trigger modal error displays directly, for example
 * the relocation-fixup dialog after {@code set_image_base}. MCP writes are often synthetic
 * (overlay blocks, generated data, scripted code), so those modals are noise for an otherwise
 * automated session.
 *
 * The listener is inserted ahead of AutoAnalysisPlugin's listener before each write. When
 * analysis ends shortly after an MCP write, the message log is copied to the Ghidra log and
 * cleared, so AutoAnalysisPlugin sees no messages and does not open its dialog. During the same
 * window, {@link Msg} info/warning/error displays are logged instead of shown. Manual analysis
 * outside the pending window keeps the normal dialog behavior.
 */
public final class QuietAnalysis implements AutoAnalysisManagerListener, ErrorDisplay {

	public static final String OPTION_CATEGORY = "GhidraMCP HTTP Server";
	public static final String OPTION_NAME = "Quiet MCP edits";

	/** Scope summaries to analysis that ends within this window after an MCP write. */
	public static final long PENDING_WINDOW_NANOS = TimeUnit.MINUTES.toNanos(2);

	private final PluginTool tool;
	private final ErrorDisplay delegate = new DockingErrorDisplay();
	private volatile boolean quiet;
	private volatile long pendingSince;

	public QuietAnalysis(PluginTool tool) {
		this.tool = tool;
		Msg.setErrorDisplay(this);
	}

	/**
	 * Refreshes the quiet setting and orders this listener ahead of AutoAnalysisPlugin before an
	 * MCP write. Must run on the Swing EDT. Listener failures must never fail the write itself.
	 */
	public void prepare(Program program) {
		try {
			// Reinstall before every write; tool startup may replace the global display.
			Msg.setErrorDisplay(this);
			quiet = tool.getOptions(OPTION_CATEGORY).getBoolean(OPTION_NAME, true);
			pendingSince = quiet ? System.nanoTime() : 0;
			if (program == null || !AutoAnalysisManager.hasAutoAnalysisManager(program)) {
				return;
			}
			AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
			AutoAnalysisPlugin autoAnalysis = findAutoAnalysisPlugin();
			// Remove/re-add both listeners so this one runs first and is idempotent.
			manager.removeListener(this);
			if (autoAnalysis != null) {
				manager.removeListener(autoAnalysis);
			}
			if (quiet) {
				manager.addListener(this);
			}
			if (autoAnalysis != null) {
				manager.addListener(autoAnalysis);
			}
		}
		catch (RuntimeException e) {
			Msg.warn(this, "Could not install quiet auto-analysis handling: " + e.getMessage());
		}
	}

	@Override
	public void analysisEnded(AutoAnalysisManager manager, boolean cancelled) {
		long since = pendingSince;
		long now = System.nanoTime();
		if (since != 0 && now - since > PENDING_WINDOW_NANOS) {
			pendingSince = 0;
			since = 0;
		}
		suppressPendingMessages(manager, quiet, since, now);
	}

	/**
	 * Clears pending auto-analysis messages when quiet mode is enabled and the analysis ended
	 * within the write window. Returns true when a summary was suppressed.
	 */
	public static boolean suppressPendingMessages(AutoAnalysisManager manager, boolean quiet,
			long pendingSinceNanos, long nowNanos) {
		if (!quiet || pendingSinceNanos == 0
				|| nowNanos - pendingSinceNanos > PENDING_WINDOW_NANOS) {
			return false;
		}
		MessageLog log = manager.getMessageLog();
		if (!log.hasMessages()) {
			return false;
		}
		Msg.warn(QuietAnalysis.class,
			"Auto-analysis messages (modal summary suppressed by GhidraMCP quiet mode):\n" + log);
		log.clear();
		return true;
	}

	@Override
	public void displayInfoMessage(ErrorLogger logger, Object originator, Component parent,
			String title, Object message) {
		if (isQuietWindow()) {
			Msg.info(originator, message);
			return;
		}
		delegate.displayInfoMessage(logger, originator, parent, title, message);
	}

	@Override
	public void displayErrorMessage(ErrorLogger logger, Object originator, Component parent,
			String title, Object message, Throwable t) {
		if (isQuietWindow()) {
			Msg.warn(QuietAnalysis.class,
				"Suppressed modal error display (" + title + "): " + message);
			Msg.error(originator, message, t);
			return;
		}
		delegate.displayErrorMessage(logger, originator, parent, title, message, t);
	}

	@Override
	public void displayWarningMessage(ErrorLogger logger, Object originator, Component parent,
			String title, Object message, Throwable t) {
		if (isQuietWindow()) {
			Msg.warn(originator, message, t);
			return;
		}
		delegate.displayWarningMessage(logger, originator, parent, title, message, t);
	}

	private boolean isQuietWindow() {
		long since = pendingSince;
		if (!quiet || since == 0) {
			return false;
		}
		if (System.nanoTime() - since <= PENDING_WINDOW_NANOS) {
			return true;
		}
		pendingSince = 0;
		return false;
	}

	private AutoAnalysisPlugin findAutoAnalysisPlugin() {
		for (Plugin plugin : tool.getManagedPlugins()) {
			if (plugin instanceof AutoAnalysisPlugin) {
				return (AutoAnalysisPlugin) plugin;
			}
		}
		return null;
	}
}
