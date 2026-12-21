"""Canonical server entrypoint for GHOST backend (development and frozen builds)."""

import argparse
from collections.abc import Sequence
import errno
import logging
import os
from pathlib import Path
import sys
import threading
from typing import TextIO

# Ensure backend package root is importable when invoked directly as a script.
if not getattr(sys, "frozen", False):
    _BACKEND_ROOT = str(Path(__file__).resolve().parent)
    if _BACKEND_ROOT not in sys.path:
        sys.path.insert(0, _BACKEND_ROOT)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the GHOST backend runner."""
    parser = argparse.ArgumentParser(description="Run the GHOST local API server.")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback/interface address to bind (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="TCP port to bind (default: 8000).",
    )
    parser.add_argument(
        "--log-dir",
        default=None,
        help="Optional directory for backend rotating logs.",
    )
    parser.add_argument(
        "--shutdown-on-stdin",
        action="store_true",
        help="Trigger graceful Uvicorn shutdown on stdin 'shutdown' command or EOF.",
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse and validate CLI arguments."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if not (1 <= args.port <= 65535):
        parser.error("--port must be between 1 and 65535")
    return args


def validate_stdin_stream(stdin: TextIO | None) -> TextIO:
    """Verify stdin is available and readable for graceful shutdown control."""
    if stdin is None or getattr(stdin, "closed", True):
        raise RuntimeError(
            "Graceful shutdown via --shutdown-on-stdin requested, "
            "but stdin is unavailable or closed."
        )
    if not callable(getattr(stdin, "readline", None)):
        raise RuntimeError(
            "Graceful shutdown via --shutdown-on-stdin requested, "
            "but stdin is not readable."
        )
    return stdin


def start_stdin_shutdown_watcher(
    server: object,
    stdin: TextIO,
    logger: logging.Logger,
) -> threading.Thread:
    """Start a daemon thread that requests graceful Uvicorn shutdown on command or EOF."""

    def _watch() -> None:
        try:
            while not getattr(server, "should_exit", False):
                line = stdin.readline()
                if line == "":
                    logger.info("shutdown_requested source=stdin_eof")
                    server.should_exit = True  # type: ignore[attr-defined]
                    return
                if line.strip().lower() == "shutdown":
                    logger.info("shutdown_requested source=stdin_command")
                    server.should_exit = True  # type: ignore[attr-defined]
                    return
        except (OSError, ValueError):
            logger.info("shutdown_requested source=stdin_closed")
            server.should_exit = True  # type: ignore[attr-defined]

    watcher = threading.Thread(
        target=_watch,
        name="ghost-stdin-shutdown",
        daemon=True,
    )
    watcher.start()
    return watcher


def _is_bind_error(exc: BaseException) -> bool:
    if isinstance(exc, OSError):
        return exc.errno in {
            errno.EADDRINUSE,
            errno.EACCES,
            10048,  # WSAEADDRINUSE on Windows
            10013,  # WSAEACCES on Windows
        }
    return False


def _write_stderr(message: str) -> None:
    stream = sys.stderr
    if stream is not None and not getattr(stream, "closed", True):
        try:
            stream.write(f"{message}\n")
            stream.flush()
        except Exception:
            pass


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments, configure logging, and run Uvicorn with FastAPI lifespan."""
    args = parse_args(argv)

    if args.log_dir:
        os.environ["LOG_DIR"] = str(args.log_dir)

    from app.core.config import get_settings
    from app.core.logging import configure_logging, get_logger

    get_settings.cache_clear()
    settings = get_settings()
    configure_logging(
        settings.log_dir,
        settings.log_level,
        stream_stderr=bool(sys.stderr is not None and not getattr(sys.stderr, "closed", True)),
    )
    logger = get_logger("runner")

    # Fail closed: refuse to start the local API server without a per-launch API token.
    if not settings.ghost_api_token:
        logger.error("api_token_missing")
        _write_stderr(
            "GHOST backend requires a non-empty GHOST_API_TOKEN environment variable."
        )
        return 2

    stdin_stream: TextIO | None = None
    if args.shutdown_on_stdin:
        try:
            stdin_stream = validate_stdin_stream(sys.stdin)
        except RuntimeError as exc:
            logger.error("stdin_shutdown_unavailable error_type=RuntimeError")
            _write_stderr(str(exc))
            return 2

    import uvicorn
    from app.main import app

    logger.info(
        "runner_starting pid=%s host=%s port=%s shutdown_on_stdin=%s",
        os.getpid(),
        args.host,
        args.port,
        args.shutdown_on_stdin,
    )

    config = uvicorn.Config(
        app,
        host=args.host,
        port=args.port,
        access_log=False,
        log_config=None,
        lifespan="on",
    )
    server = uvicorn.Server(config)

    if stdin_stream is not None:
        start_stdin_shutdown_watcher(server, stdin_stream, logger)

    try:
        server.run()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        if code != 0:
            logger.error(
                "runner_failed_to_start host=%s port=%s exit_code=%s",
                args.host,
                args.port,
                code,
            )
            _write_stderr(
                f"GHOST backend failed to bind or start on {args.host}:{args.port} (exit code {code})."
            )
        return code
    except OSError as exc:
        if _is_bind_error(exc):
            logger.error(
                "runner_bind_failed host=%s port=%s errno=%s",
                args.host,
                args.port,
                exc.errno,
            )
            _write_stderr(
                f"GHOST backend could not bind to {args.host}:{args.port} (port may already be in use)."
            )
        else:
            logger.error(
                "runner_os_error host=%s port=%s error_type=%s",
                args.host,
                args.port,
                exc.__class__.__name__,
            )
            _write_stderr(f"GHOST backend OS error: {exc.__class__.__name__}")
        return 1
    except KeyboardInterrupt:
        logger.info("shutdown_requested source=keyboard_interrupt")
        return 0

    if not server.started:
        logger.error("runner_exited_before_startup host=%s port=%s", args.host, args.port)
        _write_stderr(f"GHOST backend failed to start on {args.host}:{args.port}.")
        return 1

    logger.info("runner_exited host=%s port=%s", args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
