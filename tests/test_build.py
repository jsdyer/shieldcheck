import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build import ROOT, build, metadata


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        shutil.copytree(ROOT / "web", self.root / "web")
        shutil.copyfile(ROOT / "tool.json", self.root / "tool.json")
        shutil.copyfile(ROOT / "README.md", self.root / "README.md")

    def edit(self, **changes):
        tool = json.loads((self.root / "tool.json").read_text())
        tool.update(changes)
        (self.root / "tool.json").write_text(json.dumps(tool))

    def test_build_is_scoped_to_web_and_escapes_metadata(self):
        (self.root / "private.txt").write_text("must not publish")
        self.edit(title='<img src=x onerror="bad()">')
        build(self.root)
        page = (self.root / "dist/index.html").read_text()
        self.assertIn('&lt;img', page)
        self.assertNotIn('<img', page)
        self.assertNotIn('{{', page)
        self.assertIn('href="./style.css"', page)
        self.assertFalse((self.root / "dist/private.txt").exists())
        self.assertTrue((self.root / "dist/.nojekyll").exists())

    def test_reporting_is_scoped_to_initialized_coolcode_tools(self):
        for owner, slug, enabled in [
            ("jsdyer", "coolcode-tool-template", False),
            ("another-owner", "my-tool", False),
            ("jsdyer", "my-tool", True),
        ]:
            with self.subTest(owner=owner, slug=slug):
                self.edit(id=slug, url=f"/{slug}/", source=f"https://github.com/{owner}/{slug}")
                build(self.root)
                page = (self.root / "dist/index.html").read_text()
                self.assertEqual('/assets/tool-metrics.js' in page, enabled)
                self.assertEqual(f'https://coolcode.ca/report/?tool={slug}' in page, enabled)
                self.assertNotIn("{{", page)

    def test_archive_rejects_legacy_history_unlisted_files_and_mixed_captures(self):
        data = self.root / "web/data"
        shutil.rmtree(data, ignore_errors=True)
        (data / "captures").mkdir(parents=True)
        index = data / "index.json"
        index.write_text(json.dumps({"captures": []}))
        with self.assertRaisesRegex(ValueError, "Legacy archive"):
            build(self.root)
        index.write_text(json.dumps({"schema": "dns-captures-v2", "captures": []}))
        bad = data / "captures/2026-11-30T18.json"
        bad.write_text(json.dumps({"schema": "dns-captures-v2", "rows": [{"feed": "openphish"}]}))
        with self.assertRaisesRegex(ValueError, "Unlisted"):
            build(self.root)
        index.write_text(json.dumps({"schema": "dns-captures-v2", "captures": [{"id": bad.stem}]}))
        with self.assertRaisesRegex(ValueError, "Unapproved"):
            build(self.root)

    def test_static_comparison_uses_saved_security_totals(self):
        data = self.root / "web/data"
        shutil.rmtree(data, ignore_errors=True)
        (data / "captures").mkdir(parents=True, exist_ok=True)
        capture_id = "2026-11-30T18"
        (data / "index.json").write_text(json.dumps({"schema": "dns-captures-v2", "captures": [{"id": capture_id, "domains": 12}]}))
        (data / "captures" / f"{capture_id}.json").write_text(json.dumps({
            "schema": "dns-captures-v2", "captured": "2026-11-30T18:00:00Z",
            "summary": [{"level": "security", "name": "Filter A", "blocked": 3, "live": 9},
                        {"level": "security", "name": "Filter B", "blocked": 0, "live": 0}],
            "rows": [{"domain": "excluded.invalid", "feed": "urlhaus"}]
        }))
        build(self.root)
        page = (self.root / "dist/index.html").read_text()
        self.assertIn("12 feed domains tested on November 30, 2026", page)
        self.assertIn("3 blocked of 9 classifiable live domains", page)
        self.assertIn("No classifiable live domains", page)
        self.assertNotIn("excluded.invalid", page)

    def test_url_matches_tool_id(self):
        self.edit(url="/different/")
        with self.assertRaises(ValueError): metadata(self.root)

    def test_requires_a_source_sentence_and_a_guide_note(self):
        (self.root / "README.md").write_text("# A tool")
        with self.assertRaisesRegex(ValueError, "README note"):
            metadata(self.root)
        self.edit(data_info={"mode": "local", "detail": ""})
        with self.assertRaisesRegex(ValueError, "homepage card"):
            metadata(self.root)

    def test_browser_access_is_explicit(self):
        self.edit(access="install")
        with self.assertRaisesRegex(ValueError, "immediately usable"):
            metadata(self.root)

    def test_failed_build_keeps_existing_output(self):
        build(self.root)
        existing = (self.root / "dist/index.html").read_bytes()
        self.edit(source="javascript:bad()")
        with self.assertRaises(ValueError): build(self.root)
        self.assertEqual((self.root / "dist/index.html").read_bytes(), existing)


if __name__ == "__main__": unittest.main()
