"""Scanner commands must not load ignore or config files from the scanned repository."""

import os

from scan_plan_base import ScanPlanTestBase
from scripts.scan_plan import buildScanPlan
from test_repository_config import RepositoryConfigHelpers


class RepositoryConfigBypassTest(RepositoryConfigHelpers, ScanPlanTestBase):
	def testCargoAndOsvCommandsIgnoreRepositoryAuditConfig(self):
		self.writeCargo("apps/rust")
		self.writeFile("apps/rust/.cargo/audit.toml", '[advisories]\nignore = ["RUSTSEC-2020-0071"]\n')
		self.writeFile("uv.lock")
		self.writeFile("osv-scanner.toml", '[[PackageOverrides]]\nignore = true\n')
		path_lock = self.path_root.resolve() / "apps/rust/Cargo.lock"
		self.assertEqual(["cargo", "audit", "--json", "--file", str(path_lock)],
			self.project("rust", "apps/rust")["command"])
		commands_osv = [item["command"] for item in buildScanPlan(self.path_root)["projects"]
			if item["command"] and item["command"][0] == "osv-scanner"]
		self.assertEqual(2, len(commands_osv))
		for command in commands_osv:
			self.assertEqual(["--config", os.devnull], command[-2:])

	def testTrivyAndZizmorCommandsDisableRepositoryConfig(self):
		self.writeFile("Dockerfile", "FROM scratch\n")
		self.writeFile("service/pom.xml")
		self.writeFile("infra/main.tf")
		self.writeFile(".github/workflows/ci.yml", "name: ci\n")
		projects = buildScanPlan(self.path_root)["projects"]
		commands_trivy = [item["command"] for item in projects if item["tool"] == "trivy"]
		self.assertEqual(3, len(commands_trivy))
		for command in commands_trivy:
			self.assertEqual(["--config=", "--ignorefile=", "--secret-config=", "."], command[-4:])
		self.assertEqual(["zizmor", "--format", "json", "--offline", "--no-config",
			".github/workflows"], self.project("ci")["command"])
