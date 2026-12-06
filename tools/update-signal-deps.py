#!/usr/bin/env python3
"""Check for newer Signal upstream releases and update Still's pinned dependencies.

Tracks:
  1. signalapp/libsignal (rust/Cargo.toml) + its matching signalapp/boring tag
  2. org.signal:ringrtc-android on Maven Central (signal-bridge/build.gradle.kts)
  3. signalapp/Signal-Android latest stable release for USER_AGENT (rust/crates/still-signal/src/env.rs)
  4. LIBRARIES_UPDATED date stamp (rust/crates/still-signal/src/env.rs)

Usage:
  python3 tools/update-signal-deps.py [--check]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
CARGO_TOML = ROOT / "rust" / "Cargo.toml"
BRIDGE_GRADLE = ROOT / "signal-bridge" / "build.gradle.kts"
APP_GRADLE = ROOT / "app" / "build.gradle.kts"
ENV_RS = ROOT / "rust" / "crates" / "still-signal" / "src" / "env.rs"

SEMVER_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def http_get(url: str, accept: str | None = None) -> str:
    headers = {"User-Agent": "still-dep-updater/1.0"}
    if accept:
        headers["Accept"] = accept
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8")


def parse_semver(version: str) -> tuple[int, int, int] | None:
    m = SEMVER_TAG_RE.match(version.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def latest_github_semver_tag(repo: str) -> str:
    """Return the highest stable vX.Y.Z tag from GitHub releases (falling back to tags)."""
    best_ver: tuple[int, int, int] | None = None
    best_tag: str | None = None

    for endpoint in (
        f"https://api.github.com/repos/{repo}/releases?per_page=30",
        f"https://api.github.com/repos/{repo}/tags?per_page=50",
    ):
        data = json.loads(http_get(endpoint, accept="application/vnd.github+json"))
        for item in data:
            if item.get("prerelease") or item.get("draft"):
                continue
            tag = item.get("tag_name") or item.get("name") or ""
            ver = parse_semver(tag)
            if ver and (best_ver is None or ver > best_ver):
                best_ver = ver
                best_tag = tag
        if best_tag:
            return best_tag

    raise RuntimeError(f"Could not find a stable semver tag for {repo}")


def boring_tag_for_libsignal(libsignal_tag: str) -> str | None:
    """Read signalapp/libsignal's Cargo.toml at `libsignal_tag` to find its required boring tag."""
    url = f"https://raw.githubusercontent.com/signalapp/libsignal/{libsignal_tag}/Cargo.toml"
    text = http_get(url)
    m = re.search(
        r'git\s*=\s*"https://github\.com/signalapp/boring(?:\.git)?"\s*,\s*tag\s*=\s*"([^"]+)"',
        text,
    )
    return m.group(1) if m else None


def latest_ringrtc_maven_version() -> str:
    """Return the highest stable X.Y.Z version of org.signal:ringrtc-android on Maven Central."""
    url = "https://repo1.maven.org/maven2/org/signal/ringrtc-android/maven-metadata.xml"
    xml_text = http_get(url)
    root = ET.fromstring(xml_text)
    best_ver: tuple[int, int, int] | None = None
    best_str: str | None = None
    for el in root.findall("./versioning/versions/version"):
        if not el.text:
            continue
        ver = parse_semver(el.text)
        if ver and (best_ver is None or ver > best_ver):
            best_ver = ver
            best_str = el.text.strip()
    if not best_str:
        raise RuntimeError("Could not find a stable org.signal:ringrtc-android version on Maven Central")
    return best_str


def bump_app_version() -> tuple[str, int]:
    """Increment patch versionName (X.Y.Z -> X.Y.(Z+1)), versionCode (+1), and USER_AGENT Still/X.Y.Z."""
    gradle_text = APP_GRADLE.read_text(encoding="utf-8")
    code_m = re.search(r"(\bversionCode\s*=\s*)(\d+)", gradle_text)
    name_m = re.search(r'(\bversionName\s*=\s*")(\d+)\.(\d+)\.(\d+)(")', gradle_text)
    if not (code_m and name_m):
        raise RuntimeError("Could not parse versionCode / versionName in app/build.gradle.kts")

    old_code = int(code_m.group(2))
    new_code = old_code + 1
    old_name = f"{name_m.group(2)}.{name_m.group(3)}.{name_m.group(4)}"
    new_name = f"{name_m.group(2)}.{name_m.group(3)}.{int(name_m.group(4)) + 1}"

    gradle_text = re.sub(r"(\bversionCode\s*=\s*)\d+", rf"\g<1>{new_code}", gradle_text, count=1)
    gradle_text = re.sub(
        r'(\bversionName\s*=\s*")\d+\.\d+\.\d+(")',
        rf"\g<1>{new_name}\g<2>",
        gradle_text,
        count=1,
    )
    APP_GRADLE.write_text(gradle_text, encoding="utf-8")

    env_text = ENV_RS.read_text(encoding="utf-8")
    env_text = env_text.replace(f"Still/{old_name}", f"Still/{new_name}")
    ENV_RS.write_text(env_text, encoding="utf-8")

    print(f"Bumped app version: {old_name} (code {old_code}) -> {new_name} (code {new_code})")
    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"version_name={new_name}\n")
            fh.write(f"version_code={new_code}\n")
    return new_name, new_code


def main() -> int:
    parser = argparse.ArgumentParser(description="Update Signal upstream dependencies in Still.")
    parser.add_argument("--check", action="store_true", help="Report available updates without modifying files.")
    parser.add_argument("--bump-version", action="store_true", help="Bump patch versionName/versionCode and exit.")
    args = parser.parse_args()

    if args.bump_version:
        bump_app_version()
        return 0

    cargo_text = CARGO_TOML.read_text(encoding="utf-8")
    gradle_text = BRIDGE_GRADLE.read_text(encoding="utf-8")
    env_text = ENV_RS.read_text(encoding="utf-8")

    cur_libsignal_m = re.search(
        r'git\s*=\s*"https://github\.com/signalapp/libsignal"\s*,\s*tag\s*=\s*"([^"]+)"',
        cargo_text,
    )
    cur_boring_m = re.search(
        r'git\s*=\s*"https://github\.com/signalapp/boring"\s*,\s*tag\s*=\s*"([^"]+)"',
        cargo_text,
    )
    cur_ringrtc_m = re.search(
        r'org\.signal:ringrtc-android:([0-9]+\.[0-9]+\.[0-9]+)',
        gradle_text,
    )
    cur_android_m = re.search(
        r'Signal-Android/([0-9]+\.[0-9]+\.[0-9]+)',
        env_text,
    )

    if not (cur_libsignal_m and cur_boring_m and cur_ringrtc_m and cur_android_m):
        raise RuntimeError("Failed to locate one or more current Signal version pins in repo files")

    cur_libsignal = cur_libsignal_m.group(1)
    cur_boring = cur_boring_m.group(1)
    cur_ringrtc = cur_ringrtc_m.group(1)
    cur_android = cur_android_m.group(1)

    new_libsignal = latest_github_semver_tag("signalapp/libsignal")
    new_ringrtc = latest_ringrtc_maven_version()
    new_android_tag = latest_github_semver_tag("signalapp/Signal-Android")
    new_android = new_android_tag.lstrip("v")

    # Only move forward (never downgrade if a prerelease/newer local pin exists).
    if parse_semver(new_libsignal) <= parse_semver(cur_libsignal):
        new_libsignal = cur_libsignal
    if parse_semver(new_ringrtc) <= parse_semver(cur_ringrtc):
        new_ringrtc = cur_ringrtc
    if parse_semver(new_android) <= parse_semver(cur_android):
        new_android = cur_android

    new_boring = cur_boring
    if new_libsignal != cur_libsignal:
        detected = boring_tag_for_libsignal(new_libsignal)
        if detected:
            new_boring = detected

    changes: list[str] = []
    if new_libsignal != cur_libsignal:
        changes.append(f"- `signalapp/libsignal`: `{cur_libsignal}` -> `{new_libsignal}`")
    if new_boring != cur_boring:
        changes.append(f"- `signalapp/boring`: `{cur_boring}` -> `{new_boring}`")
    if new_ringrtc != cur_ringrtc:
        changes.append(f"- `org.signal:ringrtc-android`: `{cur_ringrtc}` -> `{new_ringrtc}`")
    if new_android != cur_android:
        changes.append(f"- `Signal-Android` user-agent version: `{cur_android}` -> `{new_android}`")

    changed = bool(changes)
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    if changed and not args.check:
        if new_libsignal != cur_libsignal:
            cargo_text = re.sub(
                r'(git\s*=\s*"https://github\.com/signalapp/libsignal"\s*,\s*tag\s*=\s*")[^"]+(")',
                rf"\g<1>{new_libsignal}\g<2>",
                cargo_text,
            )
            cargo_text = cargo_text.replace(
                f"signalapp/libsignal {cur_libsignal}",
                f"signalapp/libsignal {new_libsignal}",
            )
        if new_boring != cur_boring:
            cargo_text = re.sub(
                r'(git\s*=\s*"https://github\.com/signalapp/boring"\s*,\s*tag\s*=\s*")[^"]+(")',
                rf"\g<1>{new_boring}\g<2>",
                cargo_text,
            )
        CARGO_TOML.write_text(cargo_text, encoding="utf-8")

        if new_ringrtc != cur_ringrtc:
            gradle_text = gradle_text.replace(
                f"org.signal:ringrtc-android:{cur_ringrtc}",
                f"org.signal:ringrtc-android:{new_ringrtc}",
            )
            BRIDGE_GRADLE.write_text(gradle_text, encoding="utf-8")

        if new_android != cur_android:
            env_text = env_text.replace(f"Signal-Android/{cur_android}", f"Signal-Android/{new_android}")
            env_text = env_text.replace(f"Signal-Android `v{cur_android}`", f"Signal-Android `v{new_android}`")
        if new_libsignal != cur_libsignal:
            env_text = env_text.replace(f"libsignal {cur_libsignal}", f"libsignal {new_libsignal}")
        env_text = re.sub(
            r'(pub const LIBRARIES_UPDATED: &str = ")[^"]+(";)',
            rf"\g<1>{today}\g<2>",
            env_text,
        )
        ENV_RS.write_text(env_text, encoding="utf-8")

    summary = "\n".join(changes) if changes else "All Signal dependencies are already up to date."
    print(summary)
    print(
        f"Current/Target: libsignal={cur_libsignal}->{new_libsignal}, "
        f"boring={cur_boring}->{new_boring}, "
        f"ringrtc={cur_ringrtc}->{new_ringrtc}, "
        f"signal-android={cur_android}->{new_android}"
    )

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"changed={'true' if changed else 'false'}\n")
            fh.write(f"libsignal={new_libsignal}\n")
            fh.write(f"ringrtc={new_ringrtc}\n")
            fh.write(f"signal_android={new_android}\n")
            fh.write("summary<<EOF\n")
            fh.write(summary + "\n")
            fh.write("EOF\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
