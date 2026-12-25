"""Which folders of a project hold no code of its own: those its .gitignore files set aside, and by their name dist/ and build/.

A working folder, unlike a fresh clone, holds what the last build left there (target/, out/, coverage/, a virtual environment…): copies of the project's
code and of its dependencies. The project has already told git which folders those are.

  - a folder that .gitignore sets aside, itself (target/) or through its content (logs/*), is not read;
  - neither is dist/, nearly always the output of a build even when it is committed;
  - build/ is read only when a .gitignore above it leaves it in: it often holds scripts, but without a .gitignore nothing tells them from an output;
  - node_modules is read only when .gitignore names it by its path to keep it (!packages/node_modules): some projects write their packages there.

A single file named by .gitignore is still read (.env, config/local.yml): git leaves it out because it is private, not because it is a copy.
The report names the folders that were not read, `--all-folders` reads them. docs/scan-project.js holds a port of this module (tests/test_folders.py
compares the two, and this one with git).
"""
import re

ANY_FILE = "\uffff\uffff\uffff"          # a file name no .gitignore spells out: what sets it aside sets aside all that its folder holds


def pattern(line: str):
    """A line of .gitignore as (regex on the path below its folder, True if it brings files back, True if it is about folders only); None if it says nothing."""
    line = re.sub(r"(?<!\\)[ \t]+$", "", line.rstrip("\r\n"))
    back = line.startswith("!")
    line = line[1:] if back else line
    if not line or (line[0] == "#" and not back):
        return None
    folders = line.endswith("/")
    line = line[:-1] if folders else line
    if not line:                                 # "/" alone matches nothing
        return None
    anywhere = "/" not in line                   # without a slash the name counts at any depth
    line = line[1:] if line.startswith("/") else line
    out, i = ["(?:.*/)?" if anywhere else ""], 0
    while i < len(line):
        c = line[i]
        end = line.find("]", i + 3 if line[i + 1: i + 2] in ("!", "^") else i + 2) if c == "[" else -1
        if line.startswith("**/", i) and (not i or line[i - 1] == "/"):
            out.append("(?:.*/)?")
            i += 3
        elif line[i:] == "**" and i and line[i - 1] == "/":
            out.append(".+")
            i += 2
        elif c == "*":
            while line[i: i + 1] == "*":
                i += 1
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[" and end < 0:                # never closed: git finds nothing with it
            return None
        elif c == "[":                            # [Bb]uild, *.py[co], [!a]
            body = line[i + 1:end]
            no = body[0] in "!^"
            out.append("(?!/)[" + ("^" if no else "") + re.sub(r"([\\\[\]^])", r"\\\1", body[1:] if no else body) + "]")
            i = end + 1
        else:
            i += c == "\\" and i + 1 < len(line)
            out.append(re.escape(line[i]))
            i += 1
    return "".join(out), back, folders


def above(path: str):
    """The folders that hold a file or a folder, the closest first, the project ("") last."""
    while path:
        path = path.rpartition("/")[0]
        yield path


class Folders:
    """Fed with the .gitignore files of a project before the folders they are about, it says which files to read."""

    def __init__(self):
        self.rules, self.known = {}, {}

    def learn(self, folder: str, text: str):
        """The .gitignore of a folder ("" for the project's own), before the folders it holds are asked about."""
        self.known.pop(folder, None)             # `python -m venv` writes one that says * in the folder it creates
        ps = []
        for rx, back, only in filter(None, map(pattern, text.split("\n"))):
            try:
                ps.insert(0, (re.compile(rx), back, only))
            except re.error:                     # [z-a]: matches nothing
                pass
        self.rules[folder] = (re.compile("|".join(f"(?:{p[0].pattern})" for p in ps)), ps) if ps else None

    def decision(self, path: str, is_folder: bool):
        """The line that decides for this path alone, as git does: the last one that matches, the closest .gitignore first. None if no line is about it."""
        for f in above(path):
            rules = self.rules.get(f)
            rel = path[len(f) + 1:] if f else path
            if rules and rules[0].fullmatch(rel):
                for p in rules[1]:
                    if (is_folder or not p[2]) and p[0].fullmatch(rel):
                        return p
        return None

    def ignored(self, path: str, is_folder: bool) -> bool:
        p = self.decision(path, is_folder)
        return bool(p) and not p[1]

    def brought_back(self, folder: str) -> bool:
        """Is this node_modules one that .gitignore names by its path to keep it? !packages/node_modules: the project's own code, as in Node-RED. Not !node_modules,
        which keeps copies of the dependencies."""
        p = self.decision(folder, True) if "/" in folder and not folder.endswith("/.git") else None
        return bool(p) and p[1] and not p[0].pattern.startswith("(?:.*/)?")

    def state(self, folder: str) -> str:
        """"in"; "aside", with all that it holds; or "content": set aside but for the files brought back one by one."""
        if folder not in self.known:
            parent, _, name = folder.rpartition("/")
            if folder and self.state(parent) == "aside":
                s = "aside"
            elif folder and (name == "dist" or (name == "build" and not any(f in self.rules for f in above(folder))) or self.ignored(folder, True)):
                s = "aside"
            else:
                s = "content" if self.ignored(f"{folder}/{ANY_FILE}" if folder else ANY_FILE, False) else "in"
            self.known[folder] = s
        return self.known[folder]

    def reads(self, path: str) -> bool:
        s = self.state(path.rpartition("/")[0])
        return s == "in" or (s == "content" and not self.ignored(path, False))

    def name(self, folder: str):
        """How the report calls a folder that is not read: by the highest one set aside. None for the settings of a tool (.idea, .vscode)."""
        top = next((f for f in [*reversed([folder, *above(folder)])] if f and self.state(f) != "in"), "")
        return top if top and not top.rpartition("/")[2].startswith(".") else None
