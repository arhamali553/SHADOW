"""SHADOW Native Passive Security Analysis Engine.

Offline, defensive analysis of user-supplied HTTP responses, sanitized HAR
files, certificate metadata, and application configuration exports.
"""

from app.services.native_engine.engine import NativeAnalysisEngine, native_engine

__all__ = ["NativeAnalysisEngine", "native_engine"]
