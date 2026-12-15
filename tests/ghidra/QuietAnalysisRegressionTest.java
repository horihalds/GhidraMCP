// Headless regression for the quiet-mode auto-analysis summary policy.
//
// The GUI listener integration is exercised live in the CodeBrowser; this test covers the
// policy that decides whether a pending MCP-triggered analysis summary is cleared.

import com.lauriewired.ghidramcp.gui.QuietAnalysis;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;

public class QuietAnalysisRegressionTest extends GhidraScript {

	@Override
	public void run() throws Exception {
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		MessageLog log = manager.getMessageLog();
		long now = System.nanoTime();

		clearAndAppend(log, "quiet-mode test warning");
		if (!QuietAnalysis.suppressPendingMessages(manager, true, now, now)) {
			throw new AssertionError("quiet mode did not suppress a pending analysis summary");
		}
		if (log.hasMessages()) {
			throw new AssertionError("quiet mode left analysis messages in the log");
		}
		println("PASS: quiet mode cleared a pending analysis summary");

		clearAndAppend(log, "quiet-mode disabled warning");
		if (QuietAnalysis.suppressPendingMessages(manager, false, now, now)) {
			throw new AssertionError("suppression ran while quiet mode was disabled");
		}
		if (!log.hasMessages()) {
			throw new AssertionError("disabled quiet mode cleared analysis messages");
		}
		println("PASS: disabled quiet mode preserves the analysis summary");

		clearAndAppend(log, "quiet-mode stale warning");
		long stale = now - QuietAnalysis.PENDING_WINDOW_NANOS - 1;
		if (QuietAnalysis.suppressPendingMessages(manager, true, stale, now)) {
			throw new AssertionError("suppression ran outside the pending window");
		}
		if (!log.hasMessages()) {
			throw new AssertionError("stale analysis messages were cleared");
		}
		println("PASS: quiet mode ignores analysis outside the pending window");

		log.clear();
		println("REGRESSION PASSED: quiet auto-analysis summary policy");
	}

	private void clearAndAppend(MessageLog log, String message) {
		log.clear();
		log.appendMsg(message);
	}
}
