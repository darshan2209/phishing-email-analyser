"""Phishing Email Analyser: offline .eml header, URL and attachment checks."""

from .analyser import Analysis, analyse_bytes, analyse_file

__all__ = ["Analysis", "analyse_bytes", "analyse_file"]
__version__ = "0.1.0"
