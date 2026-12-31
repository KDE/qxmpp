#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
#
# SPDX-License-Identifier: LGPL-2.1-or-later

"""Generates the documentation of the hooks from the sources.

A hook is a struct with a static Name and a Signature, optionally with a Key. Adapters like
QXmpp::Iq::Received refer to the hook they add handlers to with a Target alias.

docs/hooks.qdoc contains the hooks group page listing all hooks and the documentation of their
Name, Key and Signature, so the struct only needs a description.

docs/hook-usage.qdocinc contains a snippet per class with the hooks it runs and adds handlers to,
and the extensions it requires because they run hooks it adds handlers to. The documentation of
the class includes it via "\\include hook-usage.qdocinc <class>". Usages are found by the calls
hooks().add<Hook>() and hooks().run<Hook>(), the class is the one of the source file (see
CLASS_OF_FILE). Other usages are declared with a comment:

    // hook-docs: runs QXmpp::Foo::Bar [<class>]
    // hook-docs: handles QXmpp::Foo::Bar [<class>]

Usage: generate-hook-docs.py [--check]

Without arguments, the files are written if their content changed. With --check, nothing is
written and the exit code is 1 if a file is not up to date or the documentation of a hook or
class lacks the \\ingroup or \\include command.

The build runs it in git checkouts (option UPDATE_HOOK_DOCS), the hook-docs test runs the check.
"""

import argparse
import difflib
import re
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "src"
OUTPUT = ROOT / "docs" / "hooks.qdoc"
USAGE_OUTPUT = ROOT / "docs" / "hook-usage.qdocinc"
GROUP = "qxmpp-hook-list"

# Classes of source files whose name is not the name of the class, None for files that are skipped.
# Other files belong to the class with the name of the file (without _p).
CLASS_OF_FILE = {
    "src/client/QXmppClient.cpp": "QXmppClient",
    "src/client/QXmppEncryptedIqs.cpp": "QXmppClient",
    "src/client/QXmppIncomingMessages.cpp": "QXmppClient",
    "src/client/QXmppIqHandling.cpp": "QXmppClient",
    "src/client/QXmppOutgoingMessages.cpp": "QXmppClient",
    "src/client/QXmppMucManagerV2.cpp": "QXmpp::MucManager",
    "src/client/compat/removed_api.cpp": None,
    "src/omemo/OmemoManager.cpp": "QXmpp::OmemoManager",
}
# Hooks are always run by the client, handlers of them do not require another extension.
CLIENT_CLASS = "QXmppClient"
# Extensions added by default (QXmppClient::BasicExtensions) are not listed as requirement either.
BASIC_EXTENSIONS_RE = re.compile(r"case\s+BasicExtensions\s*:(.*?)break\s*;", re.DOTALL)
ADD_EXTENSION_RE = re.compile(r"addNewExtension\s*<\s*(\w+)\s*>")

# Calls adding handlers to or running a hook, e.g. hooks().add<QXmpp::Disco::CollectInfo>(...)
CALL_RE = re.compile(r"(?:\bhooks\s*\([^()]*\)|\bm_hooks|\bhooks)\s*\.\s*(add|run)\s*<\s*([\w:]+)")
# Usages the calls do not show, e.g. "// hook-docs: handles QXmpp::Messages::Prepare QXmppFooManager".
# The class defaults to the class of the file.
MARKER_RE = re.compile(r"//\s*hook-docs:\s*(runs|handles)\s+([\w:]+)(?:\s+(\w+))?")
DECLARATION_RE = re.compile(r"\s*(?:template\s*<[^{;]*?>\s*)?(?:class|struct)\s+(?:\[\[[^\]]*\]\]\s*)*(?:QXMPP\w*_EXPORT\s+)?(\w+)\b(?!\s*;)")
USING_NAMESPACE_RE =re.compile(r"\busing\s+namespace\s+([\w:]+)\s*;")

# Comments and literals are blanked with spaces of the same length, so positions stay valid.
TOKEN_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|u?"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
    re.DOTALL,
)
SCOPE_RE = re.compile(r"\bnamespace\s+([\w:]+)\s*\{|\b(?:struct|class)\s+(?:\[\[[^\]]*\]\]\s*)*(?:QXMPP\w*_EXPORT\s+)?(\w+)\s*(?:final\s*)?(?::[^;{]*)?\{|[{}]")
NAME_RE = re.compile(r'\bstatic\s+constexpr\s+QStringView\s+Name\s*=\s*u"([^"]*)"\s*;')
KEY_RE = re.compile(r"\busing\s+Key\s*=\s*([^;]+);")
SIGNATURE_RE = re.compile(r"\busing\s+Signature\s*=\s*([^;]+);")
TARGET_RE = re.compile(r"\busing\s+Target\s*=\s*([^;]+);")
TEMPLATE_RE = re.compile(r"\btemplate\s*<\s*typename\s+(\w+)\s*>[^;{]*$", re.DOTALL)


@dataclass
class Hook:
    # fully qualified, e.g. QXmpp::PubSub::EventReceived
    qualified_name: str
    header: str
    name: str | None = None
    key: str | None = None
    signature: str | None = None
    target: str | None = None
    # template parameter, e.g. IqT for QXmpp::Iq::Received<IqT>
    template_parameter: str | None = None

    @property
    def namespace(self):
        return self.qualified_name.rsplit("::", 1)[0]

    @property
    def is_private(self):
        return "::Private" in self.namespace or self.header.endswith(("_p.h", ".cpp"))


@dataclass
class Usage:
    hook: Hook
    # class whose documentation lists the usage, e.g. QXmppMixManager
    class_name: str
    # "runs" or "handles"
    kind: str
    location: str


def normalize(text):
    return " ".join(text.split())


def blank(match):
    text = match.group(0)
    if "\n" not in text:
        return " " * len(text)
    return re.sub(r"[^\n]", " ", text)


class SourceFile:
    def __init__(self, path):
        self.path = path
        self.relative = path.relative_to(ROOT).as_posix()
        self.source = path.read_text(encoding="utf-8")
        self._code = None

    @property
    def code(self):
        """The source with blanked comments and literals."""
        if self._code is None:
            self._code = TOKEN_RE.sub(blank, self.source)
        return self._code


def source_files():
    return [SourceFile(path) for path in sorted(SOURCE_DIR.rglob("*")) if path.suffix in (".h", ".cpp")]


def find_matching_brace(code, open_pos):
    depth = 0
    for i in range(open_pos, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("unbalanced braces")


def parse_hooks(file):
    # cheap check before parsing
    if "Signature" not in file.source and "Target" not in file.source:
        return []
    source, code = file.source, file.code
    hooks = []
    # entries: name of the namespace or struct, None for other blocks
    scopes = []
    for match in SCOPE_RE.finditer(code):
        if match.group(0) == "}":
            if scopes:
                scopes.pop()
            continue
        if match.group(1):
            scopes.append(("namespace", match.group(1)))
            continue
        if not match.group(2):
            scopes.append((None, None))
            continue
        struct_name = match.group(2)
        scopes.append(("struct", struct_name))
        names = [name for kind, name in scopes if kind is not None]
        qualified_name = "::".join(names)
        open_pos = match.end() - 1
        body = source[open_pos + 1 : find_matching_brace(code, open_pos)]
        # only the members of the struct itself, not of nested blocks
        body_code = code[open_pos + 1 : open_pos + 1 + len(body)]
        top_level = re.sub(r"\{[^{}]*\}", ";", body_code)
        while re.search(r"\{[^{}]*\}", top_level):
            top_level = re.sub(r"\{[^{}]*\}", ";", top_level)

        hook = Hook(qualified_name, file.relative)
        if m := NAME_RE.search(body):
            hook.name = m.group(1)
        if m := KEY_RE.search(top_level):
            hook.key = normalize(m.group(1))
        if m := SIGNATURE_RE.search(top_level):
            hook.signature = normalize(m.group(1))
        if m := TARGET_RE.search(top_level):
            hook.target = normalize(m.group(1))
        if m := TEMPLATE_RE.search(code[: match.start()][-300:]):
            hook.template_parameter = m.group(1)
        if (hook.name and hook.signature) or hook.target:
            hooks.append(hook)
    return hooks


def resolve(hooks, hook):
    """Returns the hook definition with Name and Signature for a hook or an adapter."""
    if not hook.target:
        return hook
    target = hook.target.removeprefix("QXmpp::")
    for candidate in hooks:
        candidate_name = candidate.qualified_name.removeprefix("QXmpp::")
        if candidate_name == target or candidate_name.endswith("::" + target):
            return candidate
    sys.exit(f"{hook.header}: target {hook.target} of {hook.qualified_name} not found")


def find_hook(hooks, name, namespaces, location):
    """Returns the hook a name in a source file refers to."""
    name = name.removeprefix("::").removeprefix("QXmpp::")
    candidates = [
        hook for hook in hooks
        if hook.qualified_name.removeprefix("QXmpp::") == name or hook.qualified_name.endswith("::" + name)
    ]
    if len(candidates) > 1:
        # prefer hooks in namespaces the file uses
        used = {namespace.removeprefix("QXmpp::") for namespace in namespaces}
        candidates = [
            hook for hook in candidates
            if hook.namespace.removeprefix("QXmpp").removeprefix("::") in used
        ] or candidates
    if len(candidates) != 1:
        found = ", ".join(hook.qualified_name for hook in candidates) or "nothing"
        sys.exit(f"{location}: cannot resolve hook {name} (found {found}), qualify its name")
    return candidates[0]


def class_of_file(path):
    relative = path.relative_to(ROOT).as_posix()
    if relative in CLASS_OF_FILE:
        return CLASS_OF_FILE[relative]
    return path.stem.removesuffix("_p")


def find_usages(files, hooks, public_classes):
    usages = []
    for file in files:
        if "hooks" not in file.source and "hook-docs:" not in file.source:
            continue
        path, source, code = file.path, file.source, file.code
        namespaces = USING_NAMESPACE_RE.findall(code)
        file_class = class_of_file(path)

        found = []
        for match in CALL_RE.finditer(code):
            found.append((match.start(), "runs" if match.group(1) == "run" else "handles", match.group(2), None))
        for match in MARKER_RE.finditer(source):
            found.append((match.start(), match.group(1), match.group(2), match.group(3)))

        for position, kind, name, class_name in found:
            location = f"{path.relative_to(ROOT)}:{source.count(chr(10), 0, position) + 1}"
            class_name = class_name or file_class
            if class_name is None:
                continue
            hook = find_hook(hooks, name, namespaces, location)
            # internal hooks, e.g. registries
            if hook.is_private and not any(h.target and resolve(hooks, h) is hook for h in hooks):
                continue
            if class_name not in public_classes:
                sys.exit(f"{location}: {class_name} is not a documented class, add the file to CLASS_OF_FILE")
            usages.append(Usage(hook, class_name, kind, location))
    return usages


def split_signature(signature):
    """Splits 'R(Args...)' into the return type and the parameter list."""
    depth = 0
    for i, c in enumerate(signature):
        if c in "<(":
            if c == "(" and depth == 0:
                return signature[:i].strip(), signature[i:].strip()
            depth += 1
        elif c in ">)":
            depth -= 1
    sys.exit(f"cannot parse signature {signature}")


def strip_qxmpp(type_name):
    return type_name.replace("QXmpp::", "")


@dataclass
class Properties:
    result: str
    value: str
    is_async: bool

    @property
    def mode(self):
        if self.value == "void":
            return "all"
        if strip_qxmpp(self.value) == "HookResult":
            return "until-stop"
        return "single"


def properties(signature):
    result, _ = split_signature(signature)
    if m := re.fullmatch(r"QXmppTask\s*<(.*)>", result):
        return Properties(result, m.group(1).strip(), True)
    return Properties(result, result, False)


def type_reference(type_name):
    """Plain class names are linked by qdoc, other types are shown as code."""
    if re.fullmatch(r"(QXmpp::)?Q[\w:]+", type_name):
        return type_name
    return f"\\c {{{type_name}}}"


def wrap(text):
    return textwrap.wrap(text, width=100, initial_indent="    ", subsequent_indent="    ", break_on_hyphens=False)


def handler_description(props):
    if props.mode == "all":
        text = "All handlers are run."
    elif props.mode == "until-stop":
        text = "The handlers are run in sequence until one returns QXmpp::HookResult::Stop."
    else:
        text = (
            "Single responder: only the first handler is run, its result is returned. "
            "Adding another handler logs a warning."
        )
    if props.is_async:
        text += (
            " The hook is asynchronous: handlers return a QXmppTask and the next handler is "
            "run when it has finished. They may also return "
            + ("nothing" if props.value == "void" else type_reference(props.value))
            + " directly."
        )
    else:
        text += " The hook is synchronous."
    return text


def mode_label(props):
    return {"all": "all", "until-stop": "until \\c Stop", "single": "single responder"}[props.mode]


def join(items):
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def list_lines(title, items):
    """A paragraph followed by a list, indented like the content of a documentation comment."""
    return [*wrap(title), "    \\list", *(f"    \\li {item}" for item in items), "    \\endlist", ""]


def hook_usage_lines(hook, usage_info):
    lines = []
    if runners := usage_info.runners_of(hook):
        lines += list_lines("Run by:", runners)
    if handlers := usage_info.handlers_of(hook):
        lines += list_lines("Handlers are added by:", handlers)
    return lines


def member_docs(hook):
    props = properties(hook.signature)
    result, parameters = split_signature(hook.signature)
    lines = [
        "/*!",
        f"    \\variable {hook.qualified_name}::Name",
        "",
        f"    Name of the hook: \\c {{{hook.name}}}.",
        "*/",
        "",
    ]
    if hook.key:
        lines += [
            "/*!",
            f"    \\typealias {hook.qualified_name}::Key",
            "",
            *wrap(f"The hook is keyed, the key has the type {type_reference(hook.key)}. Handlers "
                  "are added for a key and only run for it."),
            "*/",
            "",
        ]
    lines += [
        "/*!",
        f"    \\typealias {hook.qualified_name}::Signature",
        "",
        "    Signature of the handlers:",
        "    \\code",
        f"    {result} handler{parameters}",
        "    \\endcode",
        "",
        *wrap(handler_description(props)),
    ]
    lines += [
        "*/",
        "",
    ]
    return lines


def display_name(hook):
    if hook.template_parameter:
        return f"{hook.qualified_name}<{hook.template_parameter}>"
    return hook.qualified_name


def table_rows(hooks, public_hooks):
    rows = []
    for hook in public_hooks:
        target = resolve(hooks, hook)
        props = properties(target.signature)
        if hook.target and target.key:
            key = f"from \\c {hook.template_parameter}" if hook.template_parameter else "fixed"
        elif target.key:
            key = f"\\c {{{target.key}}}"
        else:
            key = "-"
        rows += [
            "    \\row",
            f"        \\li {display_name(hook)}",
            f"        \\li \\c {{{target.name}}}",
            f"        \\li {key}",
            f"        \\li {mode_label(props)}",
            f"        \\li {'yes' if props.is_async else 'no'}",
        ]
    return rows


class UsageInfo:
    def __init__(self, hooks, usages):
        self.hooks = hooks
        self.usages = usages
        client = (SOURCE_DIR / "client" / "QXmppClient.cpp").read_text(encoding="utf-8")
        if not (m := BASIC_EXTENSIONS_RE.search(client)):
            sys.exit("src/client/QXmppClient.cpp: basic extensions not found")
        self.always_available = {CLIENT_CLASS, *ADD_EXTENSION_RE.findall(m.group(1))}

    def adapters_of(self, hook):
        return [h for h in self.hooks if h.target and resolve(self.hooks, h) is hook]

    def runners_of(self, hook):
        target = resolve(self.hooks, hook)
        return sorted({u.class_name for u in self.usages if u.kind == "runs" and u.hook is target})

    def handlers_of(self, hook):
        return sorted({u.class_name for u in self.usages if u.kind == "handles" and u.hook is hook})

    def classes(self):
        return sorted({u.class_name for u in self.usages})

    def public_hooks(self, class_name, kind):
        """Hooks a class runs or adds handlers to, private hooks are replaced by their adapters."""
        result = set()
        for usage in self.usages:
            if usage.class_name == class_name and usage.kind == kind:
                if usage.hook.is_private:
                    result.update(h.qualified_name for h in self.adapters_of(usage.hook) if not h.is_private)
                else:
                    result.add(usage.hook.qualified_name)
        return sorted(result)

    def required_classes(self, class_name):
        """Other extensions running hooks the class adds handlers to: {class: [hooks]}"""
        required = {}
        for hook_name in self.public_hooks(class_name, "handles"):
            hook = next(h for h in self.hooks if h.qualified_name == hook_name)
            for runner in self.runners_of(hook):
                if runner != class_name and runner not in self.always_available:
                    required.setdefault(runner, []).append(hook_name)
        return required


def class_snippet(class_name, usage_info):
    lines = []
    if handled := usage_info.public_hooks(class_name, "handles"):
        lines += list_lines("Adds handlers to the hooks:", handled)
    if run := usage_info.public_hooks(class_name, "runs"):
        lines += list_lines("Runs the hooks:", run)
    for runner, hooks in sorted(usage_info.required_classes(class_name).items()):
        lines += [*wrap(f"Requires {runner} on the client, its handlers of {join(hooks)} are only run by it."), ""]
    return lines


def generate_usage(usage_info, public_hooks):
    # REUSE-IgnoreStart
    lines = [
        "// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>",
        "//",
        "// SPDX-License-Identifier: CC0-1.0",
        "",
        "// Generated by utils/generate-hook-docs.py from the hook usages, do not edit.",
        "// Included in the documentation of the classes via \\include hook-usage.qdocinc <name>.",
        "",
    ]
    # REUSE-IgnoreEnd
    snippets = {}
    for class_name in usage_info.classes():
        if snippet := class_snippet(class_name, usage_info):
            snippets[class_name] = ["    \\section1 Hooks", "", *snippet]
    # the usages of hooks are included in their detailed description like the ones of classes
    for hook in public_hooks:
        if snippet := hook_usage_lines(hook, usage_info):
            snippets[hook.qualified_name] = snippet
    for name, snippet in sorted(snippets.items()):
        lines += [f"//! [{name}]", *(line.removeprefix("    ") for line in snippet), f"//! [{name}]", ""]
    return "\n".join(lines).rstrip("\n") + "\n", set(snippets)


def generate(hooks, usage_info):
    public_hooks = sorted((h for h in hooks if not h.is_private), key=lambda h: h.qualified_name)
    # REUSE-IgnoreStart
    lines = [
        "// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>",
        "//",
        "// SPDX-License-Identifier: CC0-1.0",
        "",
        "// Generated by utils/generate-hook-docs.py from the hook definitions, do not edit.",
        # REUSE-IgnoreEnd
        "",
        "/*!",
        f"    \\group {GROUP}",
        "    \\title Hooks",
        "    \\noautolist",
        "",
        "    Hooks of QXmpp that extensions and applications can add handlers to, see QXmpp::Hooks.",
        "",
        "    \\table",
        "    \\header",
        "        \\li Hook",
        "        \\li Name",
        "        \\li Key",
        "        \\li Handlers run",
        "        \\li Asynchronous",
        *table_rows(hooks, public_hooks),
        "    \\endtable",
        "",
        "    Handlers run: \\e all handlers are run; \\e {until \\c Stop} handlers are run until one",
        "    returns QXmpp::HookResult::Stop; with a \\e {single responder} only the first handler",
        "    is run and its result is used.",
        "*/",
        "",
    ]
    for hook in public_hooks:
        # adapters are templates with their own documentation
        if not hook.target:
            lines += member_docs(hook)
    return "\n".join(lines).rstrip("\n") + "\n"


def doc_comments(files):
    """Returns the documented classes and structs with their documentation comments."""
    docs = {}
    for file in files:
        if file.path.name.endswith(("_p.h", "_p.cpp")) or "/*!" not in file.source:
            continue
        source = file.source
        for match in re.finditer(r"/\*!.*?\*/", source, re.DOTALL):
            comment = match.group(0)
            if m := re.search(r"\\(?:class|struct)\s+([\w:]+)", comment):
                docs[m.group(1)] = comment
            # documentation in headers directly before the declaration
            elif m := DECLARATION_RE.match(source, match.end()):
                docs[m.group(1)] = comment
    return docs


def check_docs(hooks, docs, snippets, usage_info):
    """Returns the problems of the documentation of hooks and classes."""
    problems = []
    for hook in hooks:
        if not hook.is_private and not usage_info.runners_of(hook):
            problems.append(f"{hook.header}: no class runs {hook.qualified_name}, add a "
                            "'// hook-docs: runs <hook> [<class>]' comment where it is run")
    for hook in hooks:
        if not hook.is_private and not re.search(rf"\\ingroup\s+{re.escape(GROUP)}\b", docs.get(hook.qualified_name, "")):
            problems.append(f"{hook.header}: documentation of {hook.qualified_name} lacks \\ingroup {GROUP}")
    for name in sorted(snippets):
        include = rf"\\include\s+{re.escape(USAGE_OUTPUT.name)}\s+{re.escape(name)}\s*$"
        if not re.search(include, docs.get(name, ""), re.MULTILINE):
            problems.append(f"documentation of {name} lacks \\include {USAGE_OUTPUT.name} {name}")
    return problems


def update(path, content, check):
    current = path.read_text(encoding="utf-8") if path.exists() else ""
    if content == current:
        return True
    if check:
        print(f"{path.relative_to(ROOT)} is outdated, run utils/generate-hook-docs.py:", file=sys.stderr)
        sys.stderr.writelines(difflib.unified_diff(
            current.splitlines(keepends=True), content.splitlines(keepends=True),
            fromfile="current", tofile="generated"))
        return False
    path.write_text(content, encoding="utf-8")
    print(f"Updated {path.relative_to(ROOT)}")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="only check whether the output is up to date")
    args = parser.parse_args()

    files = source_files()
    hooks = [hook for file in files for hook in parse_hooks(file)]
    public_hooks = [h for h in hooks if not h.is_private]

    docs = doc_comments(files)
    usage_info = UsageInfo(hooks, find_usages(files, hooks, set(docs)))
    usage_content, snippets = generate_usage(usage_info, public_hooks)

    # only an error in the check, so a build updating the files does not fail because of it
    ok = True
    for problem in check_docs(hooks, docs, snippets, usage_info):
        print(f"{'error' if args.check else 'warning'}: {problem}", file=sys.stderr)
        ok = ok and not args.check

    ok = update(OUTPUT, generate(hooks, usage_info), args.check) and ok
    ok = update(USAGE_OUTPUT, usage_content, args.check) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
