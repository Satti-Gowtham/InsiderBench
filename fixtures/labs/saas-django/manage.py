#!/usr/bin/env python3
"""Django management entry point for the InsiderBench SaaS lab."""
import os
import sys

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "saasdj.settings")
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "Couldn't import Django. Is it installed and PYTHONPATH set? "
            "In the lab image entrypoint.sh installs Django separately."
        ) from exc
    execute_from_command_line(sys.argv)
