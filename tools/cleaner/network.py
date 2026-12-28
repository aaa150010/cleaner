from __future__ import annotations

import os
import subprocess
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .errors import SyncError


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
LOCAL_NO_PROXY = "localhost,127.0.0.1,::1"


def _clean_proxy(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def detect_proxy(
    env: Mapping[str, str] | None = None,
    system_proxies: Mapping[str, str] | None = None,
) -> str | None:
    values = os.environ if env is None else env
    explicit = _clean_proxy(values.get("CLEANER_PROXY"))
    if explicit:
        return explicit
    for key in (
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        candidate = _clean_proxy(values.get(key))
        if candidate:
            return candidate
    if system_proxies is None:
        try:
            system_proxies = urllib.request.getproxies()
        except Exception:
            system_proxies = {}
    for key in ("https", "http", "all"):
        candidate = _clean_proxy((system_proxies or {}).get(key))
        if candidate:
            return candidate
    return None


def is_local_url(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return host in LOCAL_HOSTS


def redact_proxy_url(proxy: str | None) -> str | None:
    if not proxy:
        return proxy
    parsed = urllib.parse.urlsplit(proxy)
    if parsed.username is None and parsed.password is None:
        return proxy
    host = parsed.hostname or ""
    if parsed.port is not None:
        host = f"{host}:{parsed.port}"
    return urllib.parse.urlunsplit(
        (parsed.scheme, f"***@{host}", parsed.path, parsed.query, parsed.fragment)
    )


def redact_proxy_text(text: str, proxies: Sequence[str | None] = ()) -> str:
    redacted = text
    for proxy in proxies:
        if not proxy:
            continue
        for value in {proxy, redact_proxy_url(proxy) or proxy}:
            if value:
                redacted = redacted.replace(value, "***")
        parsed = urllib.parse.urlsplit(proxy)
        if parsed.password:
            redacted = redacted.replace(parsed.password, "***")
        if parsed.username:
            redacted = redacted.replace(parsed.username, "***")
    return redacted


def proxy_environment(
    proxy: str | None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    result = dict(os.environ if base_env is None else base_env)
    if not proxy:
        return result
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        result[key] = proxy
    existing = result.get("NO_PROXY") or result.get("no_proxy") or ""
    entries = [item.strip() for item in existing.split(",") if item.strip()]
    for local in ("localhost", "127.0.0.1", "::1"):
        if local not in entries:
            entries.append(local)
    no_proxy = ",".join(entries)
    result["NO_PROXY"] = no_proxy
    result["no_proxy"] = no_proxy
    return result


def git_network_args(args: Sequence[str], proxy: str | None) -> list[str]:
    result = list(args)
    if not proxy or not result or result[0] != "git":
        return result
    return [
        "git",
        "-c",
        f"http.proxy={proxy}",
        "-c",
        f"https.proxy={proxy}",
        *result[1:],
    ]


def curl_attempts(
    url: str,
    proxy: str | None,
    *,
    connect_timeout: int | float = 8,
    max_time: int | float = 30,
) -> list[list[str]]:
    common = [
        "-fsSL",
        "--connect-timeout",
        str(connect_timeout),
        "--max-time",
        str(max_time),
    ]
    attempts: list[list[str]] = []
    if proxy and not is_local_url(url):
        attempts.append(["curl", *common, "--proxy", proxy, url])
        attempts.append(["curl", *common, "--noproxy", "*", url])
    else:
        attempts.append(["curl", *common, url])
    return attempts


def _default_run(
    command: Sequence[str],
    *,
    check: bool = False,
    binary: bool = True,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[Any]:
    del check
    try:
        return subprocess.run(
            list(command),
            check=False,
            text=not binary,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=dict(env) if env is not None else None,
        )
    except subprocess.TimeoutExpired as exc:
        raise SyncError(f"{' '.join(command)} timed out after {timeout}s") from exc
    except OSError as exc:
        raise SyncError(f"{' '.join(command)} failed: {exc}") from exc


@dataclass(frozen=True)
class FetchResult:
    data: bytes
    command: tuple[str, ...]
    used_proxy: bool


def fetch_bytes_with_result(
    url: str,
    *,
    proxy: str | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    connect_timeout: int | float = 8,
    max_time: int | float = 30,
    timeout: float = 45,
    env: Mapping[str, str] | None = None,
) -> FetchResult:
    runner = _default_run if run_fn is None else run_fn
    effective_proxy = detect_proxy() if proxy is None else proxy
    commands = curl_attempts(
        url,
        effective_proxy,
        connect_timeout=connect_timeout,
        max_time=max_time,
    )
    errors: list[str] = []
    for command in commands:
        kwargs: dict[str, Any] = {
            "check": False,
            "binary": True,
            "timeout": timeout,
        }
        if env is not None:
            kwargs["env"] = env
        try:
            result = runner(command, **kwargs)
        except TypeError:
            kwargs.pop("binary", None)
            kwargs.pop("env", None)
            try:
                result = runner(command, **kwargs)
            except (SyncError, OSError, subprocess.TimeoutExpired) as exc:
                errors.append(str(exc))
                continue
        except (SyncError, OSError, subprocess.TimeoutExpired) as exc:
            errors.append(str(exc))
            continue
        stdout = getattr(result, "stdout", b"") or b""
        if isinstance(stdout, str):
            stdout = stdout.encode("utf-8")
        stderr = getattr(result, "stderr", b"") or b""
        if isinstance(stderr, bytes):
            stderr_text = stderr.decode("utf-8", errors="replace")
        else:
            stderr_text = str(stderr)
        if getattr(result, "returncode", 1) == 0 and stdout:
            return FetchResult(
                data=stdout,
                command=tuple(command),
                used_proxy="--proxy" in command,
            )
        errors.append(
            redact_proxy_text(
                stderr_text.strip()
                or f"{' '.join(command)} failed ({getattr(result, 'returncode', '?')})",
                (effective_proxy,),
            )
        )
    raise SyncError(
        f"curl failed for {url}: " + redact_proxy_text("; ".join(errors), (effective_proxy,))
    )


def fetch_bytes(
    url: str,
    *,
    proxy: str | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    connect_timeout: int | float = 8,
    max_time: int | float = 30,
    timeout: float = 45,
    env: Mapping[str, str] | None = None,
) -> bytes:
    return fetch_bytes_with_result(
        url,
        proxy=proxy,
        run_fn=run_fn,
        connect_timeout=connect_timeout,
        max_time=max_time,
        timeout=timeout,
        env=env,
    ).data
