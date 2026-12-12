#!/usr/bin/env python3
"""Build a browser tool using Python's standard library; no network required."""
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
import re
import shutil
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def metadata(root=ROOT):
    tool = json.loads((root / "tool.json").read_text(encoding="utf-8"))
    required = {"id", "title", "description", "category", "tags", "icon", "url", "source", "hosting", "access", "data_info"}
    if not isinstance(tool, dict) or set(tool) != required:
        raise ValueError("tool.json has missing or unknown fields")
    for key in required - {"tags", "data_info"}:
        if not isinstance(tool[key], str) or not tool[key].strip():
            raise ValueError(f"tool.json: {key} must be a nonempty string")
    if not SLUG.fullmatch(tool["id"]) or tool["url"] != f'/{tool["id"]}/' or tool["hosting"] != "project":
        raise ValueError("Use a lowercase tool ID, matching /id/ URL and project hosting")
    if not isinstance(tool["tags"], list) or not all(isinstance(t, str) and t.strip() for t in tool["tags"]):
        raise ValueError("tags must be an array of nonempty strings")
    if tool["access"] != "browser":
        raise ValueError("This starter produces an immediately usable browser tool; use access: browser")
    info = tool["data_info"]
    if (not isinstance(info, dict) or info.get("mode") not in ("snapshot", "live", "local", "reference", "mixed")
            or not isinstance(info.get("detail"), str) or not info["detail"].strip()):
        raise ValueError("Describe the tool's inputs for its homepage card in data_info")
    guide = (root / "README.md").read_text(encoding="utf-8")
    begin, end = "<!-- coolcode:guide -->", "<!-- /coolcode:guide -->"
    if guide.count(begin) != 1 or guide.count(end) != 1 or not guide.partition(begin)[2].partition(end)[0].strip() or guide.index(begin) > guide.index(end):
        raise ValueError("Include a practical README note between the coolcode:guide markers")
    source = urlsplit(tool["source"])
    if source.scheme != "https" or not source.hostname or source.username is not None or any(c.isspace() for c in tool["source"]) or "\\" in tool["source"]:
        raise ValueError("source must be an HTTPS URL without credentials or whitespace")
    return tool


def check_archive(stage):
    """Check the complete output, including files addressable without the UI."""
    config = json.loads((stage / "config.json").read_text())
    for feed in config["feeds"]:
        if feed["id"] != "urlhaus" or urlsplit(feed["url"]).netloc != "urlhaus-api.abuse.ch":
            raise ValueError("Unapproved feed in configuration")
    data = stage / "data"
    if not data.exists():
        return
    index = json.loads((data / "index.json").read_text())
    if index.get("schema") != "dns-captures-v2":
        raise ValueError("Legacy archive")
    expected = {data / "index.json"}
    for entry in index["captures"]:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}", entry["id"]):
            raise ValueError("Unexpected measurement ID")
        path = data / "captures" / (entry["id"] + ".json")
        expected.add(path)
        sample = json.loads(path.read_text())
        if sample.get("schema") != index["schema"]:
            raise ValueError("Legacy measurement")
        for feeds in (sample.get("feeds", {}), entry.get("feeds", {})):
            if set(feeds) - {"urlhaus"}:
                raise ValueError("Unapproved feed in archive")
        for row in sample["rows"]:
            if row["feed"] != ("control" if row.get("control") else "urlhaus"):
                raise ValueError("Unapproved measurement source")
    if expected != {p for p in data.rglob("*") if p.is_file()}:
        raise ValueError("Unlisted measurement file")


def capture_summary(data):
    """Render only aggregate results from the same saved measurement the explorer opens."""
    index_path = data / "index.json"
    if not index_path.exists():
        return "No saved measurement is included in this build.", ""
    captures = json.loads(index_path.read_text())["captures"]
    if not captures:
        return "No saved measurement is included in this build.", ""
    newest = captures[0]
    capture_id = newest["id"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}", capture_id):
        raise ValueError("Unexpected measurement ID")
    sample = json.loads((data / "captures" / f"{capture_id}.json").read_text())
    stamp = datetime.fromisoformat(sample["captured"].replace("Z", "+00:00")).astimezone(timezone.utc)
    heading = f'{newest["domains"]:,} feed domains tested on {stamp:%B %d, %Y at %H:%M UTC}.'
    if not newest["domains"]:
        return (f'{len(sample["rows"])} familiar sites checked on {stamp:%B %d, %Y at %H:%M UTC}. '
                'No usable URLhaus sample for this measurement.'), ""
    rows = []
    for provider in sample["summary"]:
        if provider["level"] == "security":
            outcome = (f'{provider["blocked"]:,} blocked of {provider["live"]:,} classifiable live domains'
                       if provider["live"] else "No classifiable live domains")
            rows.append(f'<li><strong>{escape(provider["name"])}</strong> — {outcome}.</li>')
    return heading, "<ul>" + "".join(rows) + "</ul>"


def build(root=ROOT):
    tool = metadata(root)
    output = root / "dist"
    if output.is_symlink():
        raise ValueError("dist must not be a symlink")
    web = root / "web"
    if web.is_symlink() or any(p.is_symlink() for p in web.rglob("*")):
        raise ValueError("web/ must not contain symlinks")
    with tempfile.TemporaryDirectory(prefix="coolcode-tool-") as temporary:
        stage = Path(temporary) / "site"
        shutil.copytree(web, stage)
        check_archive(stage)
        index = stage / "index.html"
        page = index.read_text(encoding="utf-8")
        for token, key in {"TITLE": "title", "DESCRIPTION": "description", "TOOL_ID": "id", "SOURCE_URL": "source"}.items():
            placeholder = "{{" + token + "}}"
            if placeholder not in page:
                raise ValueError(f"Missing template placeholder: {placeholder}")
            page = page.replace(placeholder, escape(tool[key], quote=True))
        slug = tool["id"]
        on_coolcode = (
            slug != "coolcode-tool-template"
            and tool["source"].rstrip("/") == f"https://github.com/jsdyer/{slug}"
        )
        reporting = {
            "{{VISIT_COUNTER}}": '<script defer src="/assets/tool-metrics.js" referrerpolicy="no-referrer"></script>',
            "{{ISSUE_LINK}}": f'<a href="https://coolcode.ca/report/?tool={slug}" referrerpolicy="no-referrer">Report an issue</a>',
        }
        for placeholder, markup in reporting.items():
            if placeholder not in page:
                raise ValueError(f"Missing template placeholder: {placeholder}")
            page = page.replace(placeholder, markup if on_coolcode else "")
        sample_size, sample_results = capture_summary(stage / "data")
        page = page.replace("{{SAMPLE_SIZE}}", sample_size).replace("{{SAMPLE_RESULTS}}", sample_results)
        if re.search(r"\{\{[A-Z_]+\}\}", page):
            raise ValueError("Unresolved template placeholder in web/index.html")
        index.write_text(page, encoding="utf-8")
        (stage / ".nojekyll").touch()
        if output.exists():
            shutil.rmtree(output)
        shutil.copytree(stage, output)
    print(f'Built dist/ for {tool["id"]}')


if __name__ == "__main__":
    try:
        build()
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Build failed: {exc}")
