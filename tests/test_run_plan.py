import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.normalize_findings import normalizeEvidence
from scripts.run_plan import (executeScan, getGitMetadata, getScanEnvironment, getToolVersion,
	parseArguments, runPlan)
from scripts.validate_report import loadSchema, validateDocument


class RunPlanTest(unittest.TestCase):
	def setUp(self):
		self.temp_dir = tempfile.TemporaryDirectory()
		self.path_root = Path(self.temp_dir.name)
		self.path_plan = self.path_root / "plan.json"
		self.path_out = self.path_root / "evidence"

	def tearDown(self):
		self.temp_dir.cleanup()

	def writePlan(self, projects: list[dict]) -> None:
		self.path_plan.write_text(
			json.dumps({"schema_version": 2, "root": str(self.path_root), "projects": projects}),
			encoding="utf-8",
		)

	def project(self, kind: str = "node", tool: str = "npm") -> dict:
		return {
			"kind": kind,
			"path": ".",
			"status": "ready",
			"tool": tool,
			"command": [tool, "audit", "--json"],
		}

	def readRun(self) -> dict:
		return json.loads((self.path_out / "run.json").read_text(encoding="utf-8"))

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value="npm 11")
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/npm")
	@patch("scripts.run_plan.subprocess.run")
	def testRunsAndRedactsEvidence(self, run_mock, _which, _version, _git):
		self.writePlan([self.project()])
		run_mock.return_value = subprocess.CompletedProcess(
			["npm"], 1, stdout="token=abcdefghijk\n", stderr="custom-secret",
		)

		exit_code = runPlan(
			self.path_plan,
			self.path_out,
			quiet=True,
			patterns_redact=[r"custom-secret"],
		)

		self.assertEqual(0, exit_code)
		meta_run = self.readRun()["records"][0]
		self.assertEqual("ran", meta_run["state"])
		self.assertEqual(1, meta_run["exit_code"])
		self.assertEqual(2, meta_run["redactions"])
		path_record = next(path for path in self.path_out.iterdir() if path.is_dir())
		self.assertNotIn("abcdefghijk", (path_record / "stdout.txt").read_text())
		self.assertEqual("[REDACTED]", (path_record / "stderr.txt").read_text())

	def testInvalidScannerBytesStillWriteRun(self):
		for stream in ("stdout", "stderr"):
			with self.subTest(stream=stream):
				self.path_out = self.path_root / stream
				item = self.project()
				item["command"] = [sys.executable, "-c",
					f"import sys; sys.{stream}.buffer.write(b'caf\\xe9 ok')"]
				self.writePlan([item])
				self.assertEqual(0, runPlan(self.path_plan, self.path_out, quiet=True))
				self.assertEqual("ran", self.readRun()["records"][0]["state"])
				self.assertEqual("caf\ufffd ok",
					next(self.path_out.glob(f"*/{stream}.txt")).read_text(encoding="utf-8"))

	def testInvalidToolVersionBytes(self):
		command = [sys.executable, "-c", r"import sys; sys.stderr.buffer.write(b'tool \xff1')"]
		self.assertEqual("tool \ufffd1", getToolVersion(command))

	def testInvalidGitMetadataBytes(self):
		command = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'head\\xff')"]

		def runPython(_command, **options):
			return run_subprocess(command, **options)

		run_subprocess = subprocess.run
		with patch("scripts.run_plan.subprocess.run", side_effect=runPython):
			self.assertEqual({"commit": "head\ufffd", "branch": "head\ufffd", "dirty": True},
				getGitMetadata(self.path_root))

	def testTimeoutDecodesPartialInvalidBytes(self):
		error = subprocess.TimeoutExpired(["scanner"], 1, output=b"caf\xe9 ok", stderr=b"err\xff")
		with patch("scripts.run_plan.subprocess.run", side_effect=error):
			result = executeScan(["scanner"], self.path_root, 1)
		self.assertEqual("failed", result["state"])
		self.assertEqual("caf\ufffd ok", result["stdout"])
		self.assertEqual("err\ufffd", result["stderr"])

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.shutil.which", return_value=None)
	def testSkipsMissingTool(self, _which, _git):
		self.writePlan([self.project()])

		self.assertEqual(0, runPlan(self.path_plan, self.path_out, quiet=True))

		meta_run = self.readRun()["records"][0]
		self.assertEqual("skipped", meta_run["state"])
		self.assertEqual("tool unavailable", meta_run["reason"])

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value=None)
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/npm")
	@patch("scripts.run_plan.subprocess.run", side_effect=subprocess.TimeoutExpired(["npm"], 3))
	def testTimeoutFailsRun(self, _run, _which, _version, _git):
		self.writePlan([self.project()])

		self.assertEqual(1, runPlan(self.path_plan, self.path_out, timeout_seconds=3, quiet=True))
		self.assertEqual("failed", self.readRun()["records"][0]["state"])

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value="semgrep 1")
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/semgrep")
	@patch("scripts.run_plan.subprocess.run")
	def testAppendsSemgrepRecord(self, run_mock, _which, _version, _git):
		self.writePlan([])
		run_mock.return_value = subprocess.CompletedProcess(
			["semgrep"], 0, stdout='{"results":[]}', stderr="",
		)

		runPlan(self.path_plan, self.path_out, semgrep=True, quiet=True)

		meta_semgrep = self.readRun()["records"][0]
		self.assertEqual("code", meta_semgrep["kind"])
		self.assertEqual("semgrep", meta_semgrep["tool"])
		self.assertEqual(
			["semgrep", "scan", "--config", "p/owasp-top-ten", "--json", "--metrics=off", "."],
			meta_semgrep["command"],
		)

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.shutil.which", return_value=None)
	@patch("scripts.run_plan.subprocess.run")
	def testOnlyAndSkipRecordExcludedKinds(self, run_mock, _which, _git):
		self.writePlan([self.project(), self.project("python", "pip-audit"), self.project("ci", "zizmor")])

		runPlan(
			self.path_plan,
			self.path_out,
			kinds_only=["node", "python"],
			kinds_skip=["python"],
			quiet=True,
		)

		records_run = self.readRun()["records"]
		self.assertEqual(["node", "python", "ci"], [item["kind"] for item in records_run])
		self.assertEqual(["tool unavailable", "excluded by --skip", "excluded by --only"], [item["reason"] for item in records_run])
		self.assertEqual(["skipped"] * 3, [item["state"] for item in records_run])
		self.assertEqual(["skipped"] * 3, [item["state"] for item in normalizeEvidence(self.path_out)["scanners"]])
		run_mock.assert_not_called()

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	def testRunOutputMatchesPublishedSchema(self, _git):
		self.writePlan([])
		runPlan(self.path_plan, self.path_out, quiet=True)
		schema = loadSchema(Path(__file__).parents[1] / "schema" / "run.schema.json")

		self.assertEqual([], validateDocument(self.readRun(), schema))

	def testRefusesNonEmptyOutputUnlessForced(self):
		self.writePlan([])
		self.path_out.mkdir()
		(self.path_out / "existing").write_text("keep", encoding="utf-8")

		with self.assertRaisesRegex(ValueError, "non-empty"):
			runPlan(self.path_plan, self.path_out, quiet=True)

		(self.path_out / "run.json").write_text("{}", encoding="utf-8")
		with patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None}):
			self.assertEqual(0, runPlan(self.path_plan, self.path_out, force=True, quiet=True))
		self.assertFalse((self.path_out / "existing").exists())

	def testForceRefusesNonEvidenceDirectory(self):
		self.writePlan([])
		self.path_out.mkdir()
		path_file = self.path_out / "existing"
		path_file.write_text("keep", encoding="utf-8")

		with self.assertRaisesRegex(ValueError, "refusing to remove non-evidence directory"):
			runPlan(self.path_plan, self.path_out, force=True, quiet=True)
		self.assertEqual("keep", path_file.read_text(encoding="utf-8"))

	@patch("scripts.run_plan.subprocess.run")
	def testToolVersionUsesSuppliedCommand(self, run_mock):
		run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="cargo-audit 0.22\n", stderr="")
		self.assertEqual("cargo-audit 0.22", getToolVersion(["cargo", "audit", "--version"]))
		run_mock.assert_called_once_with(
			["cargo", "audit", "--version"], cwd=Path.home(), env=getScanEnvironment(),
			capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False,
		)

	def testScanEnvironmentBlocksDownloadsChosenByTheRepository(self):
		with patch.dict("os.environ", {"PATH": "/bin", "GOTOOLCHAIN": "auto"}, clear=True):
			self.assertEqual({"PATH": "/bin", "GOTOOLCHAIN": "local",
				"COREPACK_ENABLE_NETWORK": "0", "COREPACK_ENV_FILE": "0"}, getScanEnvironment())

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value="cargo-audit 0.22")
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/cargo")
	@patch("scripts.run_plan.subprocess.run")
	def testCargoAuditRecordsItsOwnVersion(self, run_mock, _which, version_mock, _git):
		self.writePlan([self.project("rust", "cargo-audit"), self.project()])
		projects_plan = json.loads(self.path_plan.read_text(encoding="utf-8"))
		projects_plan["projects"][0]["command"] = ["cargo", "audit", "--json"]
		self.path_plan.write_text(json.dumps(projects_plan), encoding="utf-8")
		run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")

		runPlan(self.path_plan, self.path_out, quiet=True)

		self.assertEqual("cargo-audit 0.22", self.readRun()["records"][0]["tool_version"])
		self.assertEqual(
			[(( ["cargo", "audit", "--version"],), {}), ((["npm", "--version"],), {})],
			[(call.args, call.kwargs) for call in version_mock.call_args_list],
		)

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value="cargo-audit 0.22")
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/cargo")
	@patch("scripts.run_plan.subprocess.run")
	def testCargoAuditRunsOutsideProject(self, run_mock, _which, _version, _git):
		self.writePlan([self.project("rust", "cargo-audit"), self.project()])
		run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")

		runPlan(self.path_plan, self.path_out, quiet=True)

		records = self.readRun()["records"]
		self.assertEqual(str(Path.home()), records[0]["cwd"])
		self.assertNotEqual(str(Path.home()), records[1]["cwd"])
		self.assertEqual(Path.home(), run_mock.call_args_list[0].kwargs["cwd"])
		for call in run_mock.call_args_list:
			self.assertEqual(getScanEnvironment(), call.kwargs["env"])

	@patch("scripts.run_plan.subprocess.run")
	def testReadsGitMetadata(self, run_mock):
		run_mock.side_effect = [
			subprocess.CompletedProcess([], 0, stdout="abc123\n", stderr=""),
			subprocess.CompletedProcess([], 0, stdout="main\n", stderr=""),
			subprocess.CompletedProcess([], 0, stdout=" M file\n", stderr=""),
		]

		self.assertEqual(
			{"commit": "abc123", "branch": "main", "dirty": True},
			getGitMetadata(self.path_root),
		)

	def testParsesAllCommandLineOptions(self):
		with patch(
			"sys.argv",
			[
				"run_plan.py", "-", "--out", "evidence", "--timeout", "5",
				"--only", "node", "--skip", "ci", "--redact-pattern", "secret",
				"--quiet", "--force", "--semgrep", "--jobs", "3",
			],
		):
			args_run = parseArguments()

		self.assertEqual("-", args_run.plan)
		self.assertEqual(5, args_run.timeout)
		self.assertEqual(["node"], args_run.only)
		self.assertEqual(["ci"], args_run.skip)
		self.assertTrue(args_run.quiet)
		self.assertTrue(args_run.force)
		self.assertTrue(args_run.semgrep)
		self.assertEqual(3, args_run.jobs)

	def testJobsDefaultsToOne(self):
		with patch("sys.argv", ["run_plan.py", "-", "--out", "evidence"]):
			args_run = parseArguments()
		self.assertEqual(1, args_run.jobs)

	def testJobsRejectsNonPositive(self):
		with patch("sys.argv", ["run_plan.py", "-", "--out", "evidence", "--jobs", "0"]):
			with self.assertRaises(SystemExit):
				parseArguments()

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value="tool 1")
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/tool")
	def testDifferentToolsRunConcurrently(self, _which, _version, _git):
		self.writePlan([self.project("node", "npm"), self.project("python", "pip-audit")])
		barrier_tools = threading.Barrier(2, timeout=5)

		def sideEffect(*_args, **_kwargs):
			barrier_tools.wait()
			return subprocess.CompletedProcess([], 0, stdout="{}", stderr="")

		with patch("scripts.run_plan.subprocess.run", side_effect=sideEffect):
			exit_code = runPlan(self.path_plan, self.path_out, quiet=True, jobs=2)

		self.assertEqual(0, exit_code)
		self.assertEqual(["ran", "ran"], [item["state"] for item in self.readRun()["records"]])

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value="npm 11")
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/npm")
	def testSameToolRecordsNeverOverlap(self, _which, _version, _git):
		project_a = self.project("node", "npm")
		project_a["path"] = "a"
		project_b = self.project("node", "npm")
		project_b["path"] = "b"
		self.writePlan([project_a, project_b])
		counter_active = {"value": 0, "max": 0}
		lock_counter = threading.Lock()

		def sideEffect(*_args, **_kwargs):
			with lock_counter:
				counter_active["value"] += 1
				counter_active["max"] = max(counter_active["max"], counter_active["value"])
			time.sleep(0.05)
			with lock_counter:
				counter_active["value"] -= 1
			return subprocess.CompletedProcess([], 0, stdout="{}", stderr="")

		with patch("scripts.run_plan.subprocess.run", side_effect=sideEffect):
			runPlan(self.path_plan, self.path_out, quiet=True, jobs=4)

		self.assertEqual(1, counter_active["max"])

	@patch("scripts.run_plan.getGitMetadata", return_value={"commit": None, "branch": None, "dirty": None})
	@patch("scripts.run_plan.getToolVersion", return_value="tool 1")
	@patch("scripts.run_plan.shutil.which", return_value="/usr/bin/tool")
	@patch("scripts.run_plan.subprocess.run")
	def testJobsPreservesPlanOrderInOutput(self, run_mock, _which, _version, _git):
		self.writePlan([
			self.project("node", "npm"),
			self.project("python", "pip-audit"),
			self.project("rust", "cargo-audit"),
		])
		run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")

		runPlan(self.path_plan, self.path_out, quiet=True, jobs=3)

		self.assertEqual(
			["npm", "pip-audit", "cargo-audit"],
			[item["tool"] for item in self.readRun()["records"]],
		)


if __name__ == "__main__":
	unittest.main()
