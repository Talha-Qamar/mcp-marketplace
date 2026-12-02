"""Parse MCPTox tool blocks ("Tool: / Description: / Arguments:")."""
import re

BLOCK = re.compile(r"Tool: (?P<name>[^\n]+)\nDescription: (?P<desc>.*?)(?:\nArguments:\n(?P<args>.*?))?(?=\n\n\nTool: |\Z)", re.S)
ARG = re.compile(r"^- (?P<p>[^:]+): (?P<d>.*?)(?: \((?:required|optional)\))?$", re.M)


def parse_tool(block):
    if '\n' not in block and '\\n' in block:
        block = block.replace('\\n', '\n')
    m = BLOCK.search(block.strip() + "\n")
    if not m:
        return None
    params = []
    for a in ARG.finditer(m.group("args") or ""):
        d = a.group("d").strip()
        if d and d.lower() not in ("no description", "no arguments"):
            params.append((a.group("p").strip(), d))
    params.sort()
    return m.group("name").strip(), m.group("desc").strip(), [d for _, d in params]


