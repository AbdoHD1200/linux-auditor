"""Read-only checks for the OpenSSH server configuration."""

from __future__ import annotations

import glob
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ..models import Finding

DEFAULT_CONFIG_PATH = "/etc/ssh/sshd_config"


@dataclass(frozen=True)
class _ConfigValue:
    """The first value found for a configuration keyword."""

    value: str
    line: str


@dataclass(frozen=True)
class _CheckSpec:
    """Description of one SSH setting to audit."""

    check_id: str
    keyword: str
    title: str
    severity: str
    expected: str
    default: str


_CHECKS = (
    _CheckSpec(
        check_id="ssh.permit_root_login",
        keyword="permitrootlogin",
        title="SSH root login should not be enabled",
        severity="high",
        expected="not yes",
        # OpenSSH default: prohibit-password
        default="prohibit-password",
    ),
    _CheckSpec(
        check_id="ssh.password_authentication",
        keyword="passwordauthentication",
        title="SSH password authentication should be disabled",
        severity="high",
        expected="no",
        default="yes",
    ),
    _CheckSpec(
        check_id="ssh.permit_empty_passwords",
        keyword="permitemptypasswords",
        title="SSH empty passwords should be disabled",
        severity="high",
        expected="no",
        default="no",
    ),
    _CheckSpec(
        check_id="ssh.x11_forwarding",
        keyword="x11forwarding",
        title="SSH X11 forwarding should be disabled",
        severity="medium",
        expected="no",
        default="no",
    ),
    _CheckSpec(
        check_id="ssh.max_auth_tries",
        keyword="maxauthtries",
        title="SSH MaxAuthTries should be 4 or less",
        severity="medium",
        expected="4 or less",
        default="6",
    ),
)

_KEYWORDS = {spec.keyword for spec in _CHECKS}
_ROOT_LOGIN_ALLOWED = {
    "no",
    "prohibit-password",
    "forced-commands-only",
    "without-password",
}


def _tokenize(line: str) -> List[str]:
    """Split a configuration line, accepting ``Keyword value`` or ``Keyword=value``."""

    try:
        tokens = shlex.split(line, comments=True, posix=True)
    except ValueError:
        # A malformed line should not make the whole audit fail.
        return []

    if not tokens:
        return []

    if "=" in tokens[0]:
        keyword, _, value = tokens[0].partition("=")
        if keyword:
            tokens = [keyword] + ([value] if value else []) + tokens[1:]

    return tokens


def _identity(path: Path) -> Path:
    """Return a stable path used to detect recursive Include cycles."""

    try:
        return path.resolve()
    except OSError:
        return path.absolute()


def _read_lines(path: Path) -> List[str]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return handle.readlines()


def _expand_include(pattern: str, base_dir: Path) -> List[Path]:
    """Expand one Include pattern in lexical order."""

    try:
        expanded = Path(pattern).expanduser()
    except RuntimeError:
        expanded = Path(pattern)

    if expanded.is_absolute():
        matches = glob.glob(str(expanded), recursive=True)
    else:
        # sshd treats relative includes as relative to /etc/ssh. For an
        # explicitly supplied config path, its directory is the useful base.
        matches = glob.glob(str(base_dir / expanded), recursive=True)

    return [Path(match) for match in sorted(matches) if Path(match).is_file()]


def _parse_lines(
    path: Path,
    lines: List[str],
    settings: Dict[str, _ConfigValue],
    visited: Set[Path],
    errors: List[Tuple[Path, OSError]],
) -> None:
    """Collect the first value of each keyword, following Include directives."""

    for raw_line in lines:
        tokens = _tokenize(raw_line)
        if not tokens:
            continue

        keyword = tokens[0].lower()

        if keyword == "include":
            for pattern in tokens[1:]:
                for included_path in _expand_include(pattern, path.parent):
                    identity = _identity(included_path)
                    if identity in visited:
                        continue
                    visited.add(identity)

                    try:
                        included_lines = _read_lines(included_path)
                    except OSError as exc:
                        errors.append((included_path, exc))
                        continue

                    _parse_lines(
                        included_path,
                        included_lines,
                        settings,
                        visited,
                        errors,
                    )
            continue

        if keyword not in _KEYWORDS or keyword in settings:
            # sshd uses the first value it obtains for each keyword.
            continue

        settings[keyword] = _ConfigValue(
            value=" ".join(tokens[1:]),
            line=raw_line.strip(),
        )


def _status_for(spec: _CheckSpec, value: str) -> str:
    """Return pass, fail, or error for the effective value of a setting."""

    lowered = value.lower()

    if spec.keyword == "permitrootlogin":
        if lowered == "yes":
            return "fail"
        if lowered in _ROOT_LOGIN_ALLOWED:
            return "pass"
        return "error"

    if spec.keyword == "maxauthtries":
        try:
            max_tries = int(value)
        except ValueError:
            return "error"
        return "pass" if max_tries <= 4 else "fail"

    if lowered not in {"yes", "no"}:
        return "error"
    return "pass" if lowered == "no" else "fail"


def _evaluate(spec: _CheckSpec, setting: Optional[_ConfigValue]) -> Finding:
    if setting is None:
        actual = spec.default
        evidence = (
            f"{spec.keyword} not set; using OpenSSH default: {spec.default}"
        )
    else:
        actual = setting.value
        evidence = setting.line

    status = _status_for(spec, actual)

    if status == "error" and setting is not None:
        evidence = f"{evidence} (unrecognized value: {setting.value!r})"

    return Finding(
        check_id=spec.check_id,
        title=spec.title,
        status=status,
        severity=spec.severity,
        expected=spec.expected,
        actual=actual,
        evidence=evidence,
        cis_id=None,
    )


def _config_error(path: Path, exc: OSError) -> Finding:
    return Finding(
        check_id="ssh.config",
        title="SSH configuration is readable",
        status="error",
        severity="high",
        expected="readable configuration file",
        actual=str(path),
        evidence=str(exc),
        cis_id=None,
    )


def check_ssh(config_path: str = DEFAULT_CONFIG_PATH) -> list[Finding]:
    """Audit an OpenSSH server configuration without modifying anything.

    Missing or unreadable configuration files produce an error Finding and
    never raise.
    """

    main_path = Path(config_path)

    try:
        main_lines = _read_lines(main_path)
    except OSError as exc:
        return [_config_error(main_path, exc)]

    settings: Dict[str, _ConfigValue] = {}
    visited: Set[Path] = {_identity(main_path)}
    errors: List[Tuple[Path, OSError]] = []

    _parse_lines(main_path, main_lines, settings, visited, errors)

    findings = [_evaluate(spec, settings.get(spec.keyword)) for spec in _CHECKS]
    findings.extend(_config_error(path, exc) for path, exc in errors)
    return findings
