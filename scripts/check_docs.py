#!/usr/bin/env python3
"""Check the design contract offline using Python's standard library."""

from collections import Counter
import json
from pathlib import Path
import re
import sys
import tomllib
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
DESIGN = ROOT / "docs" / "design"
REQUIRED = (
    "README.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "assets/teeport-banner.jpg",
    "docs/design/README.md",
    "docs/design/requirements.md",
    "docs/design/architecture.md",
    "docs/design/threat-model.md",
    "docs/design/attestation-policy.md",
    "docs/design/dependencies.md",
    "docs/design/venice-legacy.md",
    "docs/design/conversation-codec.md",
    "docs/design/local-api.md",
    "docs/design/opencode.md",
    "docs/design/operations.md",
    "docs/design/verification.md",
    "docs/design/acceptance.md",
    "docs/design/execution.md",
)
ID_ROW = re.compile(r"^\|\s*[`*]*([A-Z]+-\d{2})[`*]*\s*\|", re.MULTILINE)
FENCE = re.compile(r"^(`{3,}|~{3,})([^\n]*)\n(.*?)^\1[ \t]*$", re.MULTILINE | re.DOTALL)
LINK = re.compile(r"!?\[[^\]\n]*\]\(([^)\n]+)\)")
REFERENCE = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s*(\S+)", re.MULTILINE)
HTML_LINK = re.compile(r"\b(?:href|src)=[\"']([^\"']+)[\"']")
ERRORS: list[str] = []


def fail(path: Path, message: str) -> None:
    ERRORS.append(f"{path.relative_to(ROOT)}: {message}")


def prose(text: str) -> str:
    text = FENCE.sub("", text)
    return re.sub(r"(`+).*?\1", "", text)


def anchors(text: str) -> set[str]:
    result: set[str] = set()
    counts: Counter[str] = Counter()
    for heading in re.finditer(r"^#{1,6}\s+(.+?)\s*#*\s*$", FENCE.sub("", text), re.MULTILINE):
        slug = heading.group(1).lower()
        slug = re.sub(r"[^\w\- ]", "", slug).replace(" ", "-")
        suffix = f"-{counts[slug]}" if counts[slug] else ""
        result.add(slug + suffix)
        counts[slug] += 1
    result.update(re.findall(r"\bid=[\"']([^\"']+)[\"']", text))
    return result


def check_link(source: Path, raw: str) -> None:
    # Optional Markdown link titles follow the destination.
    target = raw.strip().split()[0].strip("<>")
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc:
        return
    if parsed.path.startswith("/"):
        path = ROOT / unquote(parsed.path).lstrip("/")
    else:
        path = source.parent / unquote(parsed.path) if parsed.path else source
    path = path.resolve()
    if not path.is_relative_to(ROOT):
        fail(source, f"link escapes the repository: {target}")
        return
    if not path.exists():
        fail(source, f"missing local link target: {target}")
        return
    if parsed.fragment and path.suffix == ".md":
        if unquote(parsed.fragment) not in anchors(path.read_text()):
            fail(source, f"missing Markdown anchor: {target}")


def jsonc_to_json(text: str) -> str:
    # Preserve quoted strings while removing comments and trailing commas.
    token = r'"(?:\\.|[^"\\])*"'
    text = re.sub(
        rf"({token})|//[^\n]*|/\*.*?\*/",
        lambda match: match.group(1) or "",
        text,
        flags=re.DOTALL,
    )
    return re.sub(
        rf"({token})|,\s*(?=[}}\]])",
        lambda match: match.group(1) or "",
        text,
    )


def check_markdown(path: Path) -> None:
    text = path.read_text()
    if not text.endswith("\n"):
        fail(path, "missing final newline")
    visible = prose(text)
    for pattern in (LINK, REFERENCE, HTML_LINK):
        for match in pattern.finditer(visible):
            check_link(path, match.group(1))
    for block in FENCE.finditer(text):
        language = block.group(2).strip().split()
        if not language:
            continue
        language = language[0].lower()
        body = block.group(3)
        try:
            if language == "json":
                json.loads(body)
            elif language == "jsonc":
                json.loads(jsonc_to_json(body))
            elif language == "toml":
                tomllib.loads(body)
        except (ValueError, tomllib.TOMLDecodeError) as error:
            line = text.count("\n", 0, block.start()) + 1
            fail(path, f"invalid {language} example at line {line}: {error}")


def check_coverage() -> int:
    requirements = DESIGN / "requirements.md"
    acceptance = DESIGN / "acceptance.md"
    if not requirements.exists() or not acceptance.exists():
        return 0
    source = ID_ROW.findall(requirements.read_text())
    matrix = ID_ROW.findall(acceptance.read_text())
    for path, values in ((requirements, source), (acceptance, matrix)):
        duplicates = [key for key, count in Counter(values).items() if count > 1]
        if duplicates:
            fail(path, f"duplicate requirement rows: {', '.join(sorted(duplicates))}")
    missing, extra = set(source) - set(matrix), set(matrix) - set(source)
    if missing:
        fail(acceptance, f"requirements without grading rows: {', '.join(sorted(missing))}")
    if extra:
        fail(acceptance, f"unknown grading requirements: {', '.join(sorted(extra))}")
    if not source:
        fail(requirements, "no requirement rows found")
    return len(source)


def main() -> int:
    for name in REQUIRED:
        if not (ROOT / name).is_file():
            fail(ROOT / name, "required design deliverable missing")
    documents = sorted(ROOT.glob("*.md")) + sorted((ROOT / "docs").rglob("*.md"))
    documents += sorted((ROOT / "assets").glob("*.md"))
    for path in documents:
        check_markdown(path)
    for path in ROOT.glob("*.toml"):
        try:
            tomllib.loads(path.read_text())
        except tomllib.TOMLDecodeError as error:
            fail(path, f"invalid TOML: {error}")
    count = check_coverage()
    if ERRORS:
        print("\n".join(ERRORS), file=sys.stderr)
        return 1
    print(f"Documentation checks passed: {len(documents)} documents, {count} graded requirements.")
    print("Checks cover local links, example syntax, and matrix coverage; not runtime acceptance.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
