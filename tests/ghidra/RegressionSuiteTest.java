// Runs the Java service regression tests in one headless session.
//
// Run against an imported raw binary (see tests/run_headless_regressions.sh):
//     -postScript RegressionSuiteTest.java
//
// A missing final marker means at least one regression script failed; the analyzeHeadless log
// contains the individual PASS/FAIL lines.

import ghidra.app.script.GhidraScript;

public class RegressionSuiteTest extends GhidraScript {

	private static final String[] TESTS = {
		"ApplyDataTypeRegressionTest.java",
		"StructEditingRegressionTest.java",
		"DeleteDataTypeRegressionTest.java",
		"ClassMembersRegressionTest.java",
		"VariableEditingRegressionTest.java",
		"DisassembleBytesRegressionTest.java",
		"QuietAnalysisRegressionTest.java",
		"MemoryBlockRegressionTest.java",
		"AnalysisHeuristicsRegressionTest.java",
		"PerformanceBoundsRegressionTest.java",
		"FunctionCountRegressionTest.java",
		"ExternalLocationRegressionTest.java",
	};

	@Override
	public void run() throws Exception {
		for (String test : TESTS) {
			println("RUN: " + test);
			runScript(test);
		}
		println("REGRESSION SUITE PASSED");
	}
}
