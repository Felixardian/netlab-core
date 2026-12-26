#!/usr/bin/env python3
"""Check the uTLS fingerprint catalogue against upstream.

Compares the pinned catalogue in this repo
(crates/common/src/utls_catalog_data.rs, transcribed from
refraction-networking/utls `u_parrots.go` at the commit named
in that file's header, plus the `Hello*_Auto` aliases in
crates/common/src/utls_catalog.rs) against upstream
refraction-networking/utls at its current HEAD:

  - added fingerprint entries (new `case Hello...:` specs in
    u_parrots.go, or new ClientHelloID definitions in
    u_common.go without a spec yet),
  - removed entries (catalogue parrots upstream no longer
    defines a spec for),
  - changed entries (the spec case-block text for a parrot
    differs between the pinned commit and HEAD; whitespace
    and comment-only edits also count, the transcription
    diff review decides whether the catalogue data moves),
  - `Hello*_Auto` target changes (u_common.go vs the
    catalogue's recorded upstream targets),
  - generated (randomized) ID removals.

It also reports upstream HEAD vs the catalogue pin and the
latest upstream release tag. This script never edits the
catalogue; docs/tls-parity.md ("uTLS upstream update
check") has the daily-check procedure that consumes it.

Usage:
  tools/utls_upstream_check.py [--repo-root DIR]
      Online check (GitHub API + raw files). Needs network.
  tools/utls_upstream_check.py --offline \
      --parrots-pin FILE --parrots-head FILE \
      --common-head FILE [--head-sha SHA] [--release-tag TAG]
      Offline check against local copies of the upstream
      files (fixtures / air-gapped review).
  tools/utls_upstream_check.py --self-test
      Run the embedded fixture tests (no network).

Exit codes:
  0  no changes: catalogue matches upstream HEAD
  2  changes found (added/removed/changed/Auto/generated)
  3  network/fetch failure (upstream state unknown;
     do not treat as "no change")
  1  local error (catalogue or fixture parse failure, usage)
"""
import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

UPSTREAM = "refraction-networking/utls"
# ClientHelloIDs that are not fixed parrots and never enter
# the catalogue: HelloCustom/HelloGolang carry no spec, the
# HelloRandomized* IDs are generated (checked separately).
NON_PARROT_IDS = {"HelloCustom", "HelloGolang"}


class LocalError(Exception):
    pass


class FetchError(Exception):
    pass


# ---------------------------------------------------------------- catalogue

def read_catalogue(repo_root):
    """Return (pin_commit, {utls_id: catalogue_name},
    {auto_utls_id: target_utls_id}, {generated_utls_id})."""
    data_path = repo_root / "crates/common/src/utls_catalog_data.rs"
    catalog_path = repo_root / "crates/common/src/utls_catalog.rs"
    try:
        data = data_path.read_text()
        catalog = catalog_path.read_text()
    except OSError as err:
        raise LocalError(f"cannot read catalogue: {err}") from err

    pin = re.search(r"\b[0-9a-f]{40}\b", data)
    if not pin:
        raise LocalError(f"no pinned upstream commit in {data_path}")
    pin_commit = pin.group(0)

    parrots = {}
    for name, utls_id in re.findall(
        r'name:\s*"([^"]+)",\s*\n\s*utls_id:\s*"(Hello[^"]+)"', data
    ):
        if utls_id in parrots:
            raise LocalError(f"duplicate catalogue utls_id {utls_id}")
        parrots[utls_id] = name
    if not parrots:
        raise LocalError(f"no parrots parsed from {data_path}")
    name_to_id = {name: utls_id for utls_id, name in parrots.items()}

    auto = {}
    for utls_id, target_name in re.findall(
        r'utls_id:\s*"(Hello\w+_Auto)",\s*\n\s*upstream_target:\s*"([^"]+)"',
        catalog,
    ):
        if target_name not in name_to_id:
            raise LocalError(
                f"Auto alias {utls_id} targets unknown parrot {target_name}"
            )
        auto[utls_id] = name_to_id[target_name]
    if not auto:
        raise LocalError(f"no Auto aliases parsed from {catalog_path}")

    generated = set(
        re.findall(r'utls_id:\s*"(HelloRandomized\w*)"', catalog)
    )
    return pin_commit, parrots, auto, generated


# ---------------------------------------------------------------- upstream

def parse_parrots_go(text):
    """Map utls_id -> normalized spec case-block hash.

    Shared cases (`case HelloChrome_58, HelloChrome_62:`)
    give every listed ID the same block.
    """
    cases = list(re.finditer(r"(?m)^\tcase ([^:]+):", text))
    if not cases:
        raise LocalError("no `case Hello...:` specs parsed from u_parrots.go")
    specs = {}
    for index, match in enumerate(cases):
        start = match.end()
        end = cases[index + 1].start() if index + 1 < len(cases) else len(text)
        block = text[start:end]
        # Cut a trailing default arm if this is the last case.
        block = re.split(r"(?m)^\tdefault:", block)[0]
        # Normalize: drop comment lines and collapse whitespace
        # so pure reformatting does not flag a change.
        lines = [
            line.strip()
            for line in block.splitlines()
            if line.strip() and not line.strip().startswith("//")
        ]
        digest = hashlib.sha256("\n".join(lines).encode()).hexdigest()
        for utls_id in re.findall(r"Hello\w+", match.group(1)):
            specs[utls_id] = digest
    return specs


def parse_common_go(text):
    """Return ({auto_id: target_id}, {defined_id})."""
    auto = dict(
        re.findall(r"(?m)^\s*(Hello\w+_Auto)\s*=\s*(Hello\w+)", text)
    )
    defined = set(re.findall(r"(Hello\w+)\s*=\s*ClientHelloID\{", text))
    if not auto or not defined:
        raise LocalError("no Auto aliases / ClientHelloIDs parsed from u_common.go")
    return auto, defined


def fetch(url):
    request = urllib.request.Request(
        url, headers={"User-Agent": "netlab-core-utls-upstream-check"}
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        raise FetchError(f"fetch failed: {url}: {err}") from err


def fetch_upstream(pin_commit):
    """Return (head_sha, release_tag, parrots_pin, parrots_head,
    common_head) as texts."""
    head = json.loads(
        fetch(f"https://api.github.com/repos/{UPSTREAM}/commits/master")
    )
    head_sha = head.get("sha")
    if not head_sha:
        raise FetchError("upstream HEAD lookup returned no sha")
    try:
        release = json.loads(
            fetch(f"https://api.github.com/repos/{UPSTREAM}/releases/latest")
        )
        release_tag = release.get("tag_name") or "(none)"
    except (FetchError, json.JSONDecodeError):
        # A missing release must not mask the parrot check.
        release_tag = "(lookup failed)"
    raw = f"https://raw.githubusercontent.com/{UPSTREAM}"
    parrots_head = fetch(f"{raw}/{head_sha}/u_parrots.go")
    common_head = fetch(f"{raw}/{head_sha}/u_common.go")
    if head_sha == pin_commit:
        parrots_pin = parrots_head
    else:
        parrots_pin = fetch(f"{raw}/{pin_commit}/u_parrots.go")
    return head_sha, release_tag, parrots_pin, parrots_head, common_head


# ---------------------------------------------------------------- compare

def compare(catalogue, parrots_pin_text, parrots_head_text, common_head_text):
    """Return a dict of change lists (all empty = no change)."""
    _pin, parrots, auto, generated = catalogue
    specs_pin = parse_parrots_go(parrots_pin_text)
    specs_head = parse_parrots_go(parrots_head_text)
    auto_head, defined_head = parse_common_go(common_head_text)

    added = sorted(set(specs_head) - set(parrots))
    removed = sorted(set(parrots) - set(specs_head))
    changed = sorted(
        utls_id
        for utls_id in set(parrots) & set(specs_head)
        if specs_pin.get(utls_id) != specs_head[utls_id]
    )
    # Defined upstream but with no spec case and not in the
    # catalogue: a new fingerprint is landing upstream.
    defined_no_spec = sorted(
        defined_head
        - set(specs_head)
        - NON_PARROT_IDS
        - generated
        - {gid for gid in defined_head if gid.startswith("HelloRandomized")}
    )
    auto_changes = []
    for auto_id in sorted(set(auto) | set(auto_head)):
        if auto.get(auto_id) != auto_head.get(auto_id):
            auto_changes.append(
                (auto_id, auto.get(auto_id, "(absent)"),
                 auto_head.get(auto_id, "(absent)"))
            )
    generated_removed = sorted(generated - defined_head)
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "defined_no_spec": defined_no_spec,
        "auto_changes": auto_changes,
        "generated_removed": generated_removed,
    }


def has_changes(changes):
    return any(changes.values())


def report(pin_commit, head_sha, release_tag, catalogue, changes):
    _pin, parrots, _auto, _generated = catalogue
    lines = [
        f"catalogue pin: {pin_commit} ({len(parrots)} parrots)",
        f"upstream HEAD: {head_sha}"
        + (" (= pin)" if head_sha == pin_commit else " (moved past pin)"),
        f"upstream latest release: {release_tag}",
    ]
    if not has_changes(changes):
        lines.append("result: no fingerprint changes")
        return "\n".join(lines)
    lines.append("result: CHANGES FOUND")
    for label, key in [
        ("added fingerprints (upstream spec, not catalogued)", "added"),
        ("removed fingerprints (catalogued, no upstream spec)", "removed"),
        ("changed fingerprint specs (case-block text pin -> HEAD)", "changed"),
        ("defined upstream without a spec yet", "defined_no_spec"),
        ("generated IDs removed upstream", "generated_removed"),
    ]:
        if changes[key]:
            lines.append(f"{label}:")
            lines.extend(f"  {utls_id}" for utls_id in changes[key])
    if changes["auto_changes"]:
        lines.append("Auto target changes (catalogue -> upstream):")
        lines.extend(
            f"  {auto_id}: {old} -> {new}"
            for auto_id, old, new in changes["auto_changes"]
        )
    lines.append(
        "next: docs/tls-parity.md daily-check procedure "
        "(transcribe diff, update catalogue pin, structure "
        "tests, matrix re-check)"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------- self-test

_FIXTURE_CATALOGUE = (
    "0" * 40,
    {"HelloChrome_133": "chrome_133", "HelloFirefox_148": "firefox_148"},
    {"HelloChrome_Auto": "HelloChrome_133",
     "HelloFirefox_Auto": "HelloFirefox_148"},
    {"HelloRandomized"},
)
_FIXTURE_PARROTS = """package tls
func utlsIdToSpec(id ClientHelloID) (ClientHelloSpec, error) {
\tswitch id {
\tcase HelloChrome_133:
\t\treturn ClientHelloSpec{CipherSuites: []uint16{0x1301}}, nil
\tcase HelloFirefox_148:
\t\treturn ClientHelloSpec{CipherSuites: []uint16{0x1301}}, nil
\tdefault:
\t\treturn ClientHelloSpec{}, nil
\t}
}
"""
_FIXTURE_COMMON = """package tls
var (
\tHelloChrome_133 = ClientHelloID{helloChrome, "133", nil, nil}
\tHelloFirefox_148 = ClientHelloID{helloFirefox, "148", nil, nil}
\tHelloRandomized = ClientHelloID{helloRandomized, helloAutoVers, nil, nil}
\tHelloCustom = ClientHelloID{helloCustom, helloAutoVers, nil, nil}
\tHelloGolang = ClientHelloID{helloGolang, helloAutoVers, nil, nil}
)
const (
\tHelloChrome_Auto = HelloChrome_133
\tHelloFirefox_Auto = HelloFirefox_148
)
"""


def self_test():
    failures = []

    def check(label, condition):
        print(f"{'ok' if condition else 'FAIL'}: {label}")
        if not condition:
            failures.append(label)

    # No change.
    changes = compare(
        _FIXTURE_CATALOGUE, _FIXTURE_PARROTS, _FIXTURE_PARROTS, _FIXTURE_COMMON
    )
    check("identical upstream = no changes", not has_changes(changes))

    # Added + Auto retarget.
    parrots = _FIXTURE_PARROTS.replace(
        "\tdefault:",
        "\tcase HelloChrome_140:\n"
        "\t\treturn ClientHelloSpec{CipherSuites: []uint16{0x1301}}, nil\n"
        "\tdefault:",
    )
    common = _FIXTURE_COMMON.replace(
        "HelloChrome_Auto = HelloChrome_133",
        "HelloChrome_Auto = HelloChrome_140",
    ).replace(
        'HelloFirefox_148 = ClientHelloID{helloFirefox, "148", nil, nil}',
        'HelloFirefox_148 = ClientHelloID{helloFirefox, "148", nil, nil}\n'
        '\tHelloChrome_140 = ClientHelloID{helloChrome, "140", nil, nil}',
    )
    changes = compare(_FIXTURE_CATALOGUE, _FIXTURE_PARROTS, parrots, common)
    check("added parrot detected", changes["added"] == ["HelloChrome_140"])
    check(
        "Auto retarget detected",
        changes["auto_changes"]
        == [("HelloChrome_Auto", "HelloChrome_133", "HelloChrome_140")],
    )

    # Removed + changed spec + generated removal.
    parrots = _FIXTURE_PARROTS.replace("0x1301", "0x1302", 1).replace(
        "\tcase HelloFirefox_148:\n"
        "\t\treturn ClientHelloSpec{CipherSuites: []uint16{0x1301}}, nil\n",
        "",
    )
    common = _FIXTURE_COMMON.replace(
        "\tHelloRandomized = ClientHelloID{helloRandomized, helloAutoVers, nil, nil}\n",
        "",
    )
    changes = compare(_FIXTURE_CATALOGUE, _FIXTURE_PARROTS, parrots, common)
    check("removed parrot detected", changes["removed"] == ["HelloFirefox_148"])
    check("changed spec detected", changes["changed"] == ["HelloChrome_133"])
    check(
        "generated removal detected",
        changes["generated_removed"] == ["HelloRandomized"],
    )

    # Comment/whitespace-only edit is not a change.
    parrots = _FIXTURE_PARROTS.replace(
        "case HelloChrome_133:", "case HelloChrome_133:\n\t\t// comment"
    )
    changes = compare(
        _FIXTURE_CATALOGUE, _FIXTURE_PARROTS, parrots, _FIXTURE_COMMON
    )
    check("comment-only edit = no changes", not has_changes(changes))

    # Defined upstream without a spec yet.
    common = _FIXTURE_COMMON.replace(
        'HelloFirefox_148 = ClientHelloID{helloFirefox, "148", nil, nil}',
        'HelloFirefox_148 = ClientHelloID{helloFirefox, "148", nil, nil}\n'
        '\tHelloSafari_27 = ClientHelloID{helloSafari, "27", nil, nil}',
    )
    changes = compare(
        _FIXTURE_CATALOGUE, _FIXTURE_PARROTS, _FIXTURE_PARROTS, common
    )
    check(
        "defined-without-spec detected",
        changes["defined_no_spec"] == ["HelloSafari_27"],
    )

    # Real catalogue parses and is self-consistent.
    repo_root = Path(__file__).resolve().parent.parent
    try:
        pin, parrots_map, auto, generated = read_catalogue(repo_root)
        check(
            "real catalogue parses (41 parrots, 7 Auto, pin set)",
            len(parrots_map) == 41 and len(auto) == 7 and len(pin) == 40,
        )
    except LocalError as err:
        check(f"real catalogue parses ({err})", False)

    if failures:
        print(f"self-test: {len(failures)} failure(s)")
        return 1
    print("self-test: all ok")
    return 0


# ---------------------------------------------------------------- main

def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo-root", default=None,
                        help="repo root (default: parent of tools/)")
    parser.add_argument("--offline", action="store_true",
                        help="compare local upstream file copies, no network")
    parser.add_argument("--parrots-pin", help="offline: u_parrots.go at pin")
    parser.add_argument("--parrots-head", help="offline: u_parrots.go at HEAD")
    parser.add_argument("--common-head", help="offline: u_common.go at HEAD")
    parser.add_argument("--head-sha", default="(offline)",
                        help="offline: upstream HEAD sha to report")
    parser.add_argument("--release-tag", default="(offline)",
                        help="offline: upstream latest release tag to report")
    parser.add_argument("--self-test", action="store_true",
                        help="run embedded fixture tests and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    repo_root = (
        Path(args.repo_root)
        if args.repo_root
        else Path(__file__).resolve().parent.parent
    )
    try:
        catalogue = read_catalogue(repo_root)
        pin_commit = catalogue[0]
        if args.offline:
            if not (args.parrots_pin and args.parrots_head and args.common_head):
                parser.error(
                    "--offline needs --parrots-pin, --parrots-head, --common-head"
                )
            try:
                parrots_pin = Path(args.parrots_pin).read_text()
                parrots_head = Path(args.parrots_head).read_text()
                common_head = Path(args.common_head).read_text()
            except OSError as err:
                raise LocalError(f"cannot read offline fixture: {err}") from err
            head_sha, release_tag = args.head_sha, args.release_tag
        else:
            try:
                (head_sha, release_tag, parrots_pin,
                 parrots_head, common_head) = fetch_upstream(pin_commit)
            except FetchError as err:
                print(f"network failure: {err}", file=sys.stderr)
                print(
                    "upstream state unknown; retry later, "
                    "do not record as no-change",
                    file=sys.stderr,
                )
                return 3
        changes = compare(catalogue, parrots_pin, parrots_head, common_head)
    except LocalError as err:
        print(f"local error: {err}", file=sys.stderr)
        return 1

    print(report(pin_commit, head_sha, release_tag, catalogue, changes))
    return 2 if has_changes(changes) else 0


if __name__ == "__main__":
    sys.exit(main())
