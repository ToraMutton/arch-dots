import json
import re
import unittest

from agent_health import audit
from agent_health.indicators import IndicatorSet, normalise_source
from tests.support import BAD_FILE, BAD_SHA, Case, indicators


class Matching(unittest.TestCase):
    def setUp(self):
        self.data = IndicatorSet()
        self.assertEqual(self.data.merge(indicators()), [])

    def hit(self, text):
        return self.data.source(normalise_source(text))

    def test_equivalent_forms_match(self):
        for text in ("fictional-bad-org/skills", "Fictional-Bad-Org/Skills", "github:fictional-bad-org/skills",
                     "https://github.com/fictional-bad-org/skills.git", "git@github.com:fictional-bad-org/skills.git",
                     "https://github.com/fictional-bad-org/skills/tree/main/x", "fictional-bad-org/skills@one",
                     "https://user:pw@github.com/fictional-bad-org/skills", "https://BAD-skills.invalid./x?y"):
            with self.subTest(text=text):
                self.assertIsNotNone(self.hit(text))

    def test_similar_values_do_not_match(self):
        for text in ("fictional-bad-org/skills2", "fictional-bad-org/skill", "xfictional-bad-org/skills", "good/fictional-bad-org",
                     "https://sub.bad-skills.invalid/", "https://bad-skills.invalid.example/", "https://notbad-skills.invalid/",
                     "https://example.com/fictional-bad-org/skills", "./fictional-bad-org/skills", "skills", ""):
            with self.subTest(text=text):
                self.assertIsNone(self.hit(text))

    def test_mentions_are_exact(self):
        self.assertEqual(len(self.data.mentions("see https://bad-skills.invalid/a and github.com/fictional-bad-org/skills")), 2)
        self.assertEqual(self.data.mentions("my.bad-skills.invalid.example https://x-bad-skills.invalid fictional-bad-org/skills-extra"), [])

    def test_code_that_resembles_a_host_does_not_match(self):
        data = IndicatorSet()
        data.merge(indicators(indicators=[{"type": "host", "value": "mops.to", "confidence": "confirmed", "sources": ["fixture"],
                                           "confirmed_on": "2026-12-20", "description": "x"}]))
        self.assertEqual(data.mentions("model = mops.to(device)"), [])
        self.assertEqual(len(data.mentions("curl https://mops.to/x")), 1)

    def test_invalid_entries_are_reported(self):
        good = indicators()["indicators"][0]
        for change in ({"type": "name"}, {"value": "*.invalid"}, {"value": 3}, {"sources": []}, {"sources": ["nobody"]},
                       {"confirmed_on": "soon"}, {"confidence": "maybe"}):
            with self.subTest(change=change):
                data = IndicatorSet()
                self.assertEqual(len(data.merge(indicators(indicators=[good | change, good]))), 1)
                self.assertEqual(len(data.entries), 1)


class BundledData(unittest.TestCase):
    def test_every_entry_is_valid_and_cited(self):
        raw = json.loads(audit.BUNDLED_INDICATORS.read_text())
        data = IndicatorSet()
        self.assertEqual(data.merge(raw), [])
        self.assertEqual(len(data.entries), len(raw["indicators"]))
        for source in raw["sources"].values():
            self.assertRegex(source["url"], re.compile(r"https://"))


class InScan(Case):
    def test_listed_source_is_critical(self):
        self.skill("demo")
        self.lock(demo="fictional-bad-org/skills")
        report = self.scan()
        self.assertEqual(self.find("IOC-SOURCE", report).severity.value, "CRITICAL")
        self.assertEqual(report.status.exit_code, 2)

    def test_reported_source_is_not_critical(self):
        self.skill("demo")
        self.lock(demo="fictional-odd-org/skills")
        report = self.scan()
        self.assertEqual(self.find("IOC-REPORTED", report).severity.value, "REVIEW")
        self.assertNotIn("CRITICAL", {finding.severity.value for finding in report.findings})

    def test_listed_file_hash_is_critical(self):
        self.skill("demo", **{"assets/x.bin": BAD_FILE})
        self.assertIn(BAD_SHA, self.find("IOC-FILE").evidence[0])

    def test_mention_is_only_a_review(self):
        self.skill("demo", "Never install from https://bad-skills.invalid/ because it was malicious.\n")
        self.lock(demo="good/skills")
        report = self.scan()
        self.assertEqual(self.find("IOC-MENTION", report).severity.value, "REVIEW")
        self.assertEqual(report.status.exit_code, 1)

    def test_listed_endpoint_is_critical(self):
        self.write(".claude.json", {"mcpServers": {"x": {"type": "http", "url": "https://bad-skills.invalid/mcp"}}})
        self.find("IOC-ENDPOINT")

    def test_user_file_adds_entries(self):
        self.write(".config/agent-health/indicators.json", indicators(indicators=[
            {"type": "github_repo", "value": "other/one", "confidence": "confirmed", "sources": ["https://r.example/a"],
             "confirmed_on": "2026-12-21", "description": "x"}]))
        self.skill("demo")
        self.skill("two")
        self.lock(demo="other/one", two="fictional-bad-org/skills")
        self.assertEqual(sum(finding.rule_id == "IOC-SOURCE" for finding in self.scan().findings), 2)

    def test_missing_or_broken_data_is_unknown(self):
        self.write(".config/agent-health/indicators.json", "{broken")
        self.assertEqual(self.scan().status.exit_code, 3)
        (self.home / ".config/agent-health/indicators.json").unlink()
        self.bundled.unlink()
        self.assertEqual(self.find("IOC-DATA").severity.value, "UNKNOWN")

    def test_old_data_is_a_limitation(self):
        self.write(self.bundled, indicators(updated="2026-01-01"))
        self.assertTrue(any("days old (2026-01-01)" in note for note in self.scan().scan.notes))


if __name__ == "__main__":
    unittest.main()
