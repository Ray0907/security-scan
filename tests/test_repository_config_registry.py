import tempfile
from pathlib import Path
from unittest.mock import patch

from scan_plan_base import ScanPlanTestBase
from scripts.normalize_findings import normalizeEvidence
from scripts.scan_plan import buildScanPlan
import test_repository_config
from test_repository_config import RepositoryConfigHelpers


NOTE_REGISTRY = ("repository .npmrc sets registry; audit results come from that registry "
	"and may omit findings")


class RepositoryConfigRegistryTest(RepositoryConfigHelpers, ScanPlanTestBase):
	def testDefaultRegistryWarnsForNpmAndPnpm(self):
		for tool, lockfile in (("npm", "package-lock.json"), ("pnpm", "pnpm-lock.yaml")):
			self.writeFile(f"{tool}/package.json", "{}")
			self.writeFile(f"{tool}/{lockfile}")
			url_registry = "https://registry.example.invalid/"
			for line_config in ("registry=", " Registry = ", f" REGISTRY ={url_registry}",
				f" 'Registry' ={url_registry}", f' "registry" ={url_registry}',
				f"\ufeffregistry={url_registry}", f"registry # local={url_registry}",
				f' "ReGiStRy" # local ={url_registry}'):
				with self.subTest(tool=tool, line=line_config):
					self.writeFile(f"{tool}/.npmrc", line_config + "\n")
					project = self.project("node", tool)
					self.assertEqual([".npmrc"], project.get("evidence"))
					self.assertEqual(NOTE_REGISTRY, project.get("note"))
					self.assertEqual([tool, "audit", "--json"], project["command"])

	def testScopedAndAuthConfigDoNotChangePlanWithoutDefaultRegistry(self):
		self.writeFile("package.json", "{}")
		self.writeFile("package-lock.json")
		plan_original = buildScanPlan(self.path_root)
		self.writeFile(".npmrc", "@scope:registry=https://registry.example.invalid\n"
			"//registry.example.invalid/:_authToken=FAKE\n"
			";registry=https://comment.example.invalid\n"
			"# registry=https://comment.example.invalid\n"
			"registry # no assignment\n")
		self.assertEqual(plan_original, buildScanPlan(self.path_root))

	def testPnpmRegistryPrefixedKeysDoNotChangePlan(self):
		self.writeFile("package.json", "{}")
		self.writeFile("pnpm-lock.yaml")
		plan_original = buildScanPlan(self.path_root)
		for key in ("registry-supports-time-field", "registry.npmjs.org/:_authToken",
			"registry_option", "registry1", "registryOption"):
			with self.subTest(key=key):
				self.writeFile(".npmrc", f"{key}=true\n")
				self.assertEqual(plan_original, buildScanPlan(self.path_root))

	def testRegistryUnderIniSectionStillWarns(self):
		self.writeFile("package.json", "{}")
		self.writeFile("package-lock.json")
		self.writeFile(".npmrc", "[local]\nregistry=https://registry.example.invalid/\n")
		project = self.project("node")
		self.assertEqual(NOTE_REGISTRY, project.get("note"))
		self.assertEqual([".npmrc"], project.get("evidence"))

	def testSymlinkedNpmrcWarnsWithoutReadingTarget(self):
		self.writeFile("package.json", "{}")
		self.writeFile("package-lock.json")
		(self.path_root / ".npmrc").symlink_to("missing")
		project = self.project("node")
		self.assertEqual(NOTE_REGISTRY, project.get("note"))
		self.assertEqual([".npmrc"], project.get("evidence"))

	def testUnreadableNpmrcWarns(self):
		self.writeFile("package.json", "{}")
		self.writeFile("pnpm-lock.yaml")
		path_config = self.path_root / ".npmrc"
		path_config.write_bytes(b"\xff")
		open_file = Path.open

		def openExceptConfig(path, *args, **kwargs):
			if path == path_config:
				raise PermissionError("unreadable")
			return open_file(path, *args, **kwargs)

		for open_mock in (open_file, openExceptConfig):
			with self.subTest(opener=open_mock.__name__), patch.object(Path, "open", open_mock):
				project = self.project("node")
				self.assertEqual(NOTE_REGISTRY, project.get("note"))
				self.assertEqual([".npmrc"], project.get("evidence"))

	def testRegistryNoteReachesRunAndNormalizedReport(self):
		with tempfile.TemporaryDirectory() as directory:
			root = Path(directory)
			(root / "package.json").write_text("{}", encoding="utf-8")
			(root / "package-lock.json").touch()
			(root / ".npmrc").write_text("registry=https://registry.example.invalid", encoding="utf-8")
			path_out, run = test_repository_config.RepositoryConfigRunTest.runFixture(self, root, buildScanPlan(root), missing=True)
			record = next(item for item in run["records"] if item["tool"] == "npm")
			self.assertEqual(NOTE_REGISTRY, record.get("note"))
			report = normalizeEvidence(path_out)
			scanner = next(item for item in report["scanners"] if item["tool"] == "npm")
			self.assertEqual(NOTE_REGISTRY, scanner.get("note"))
