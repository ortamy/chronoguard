#!/usr/bin/env python3
"""Run the existing deterministic tests in an isolated filesystem, without Sprite or cloud credentials.

Native checkpoint and live service tests intentionally remain in their original suites.
The offline CI does not claim to test native rollback, provider access, or deployed UI.
"""
import importlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
import server as cg  # noqa: E402

EXTERNAL = {
    "test_guard.GuardTest.test_checkpoint_metadata": "requires native Sprite checkpoints",
    "test_guard.GuardTest.test_http_api": "requires live Sprite service",
    "test_guard.GuardTest.test_http_static_index": "requires deployed Vite UI",
    "test_v3.HttpHardeningTests.test_oversized_request_rejected": "requires live Sprite service",
    "test_v3.HttpHardeningTests.test_verify_known_and_unknown_checkpoint": "requires native Sprite checkpoints",
    "test_v3.HttpHardeningTests.test_health_and_connector_permissions": "requires live gateway access",
}


def flatten(suite):
    for item in suite:
        yield from flatten(item) if isinstance(item, unittest.TestSuite) else (item,)


def main():
    # Each run is independent, never reads/writes live Sprite data and never
    # passes local provider credentials into the original mock-backed tests.
    for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "CG_LLM_MOCK_URL"):
        os.environ.pop(key, None)
    with tempfile.TemporaryDirectory(prefix="chronoguard-offline-") as temp:
        root = Path(temp)
        for name in ("agent", "workspace", "audit"):
            (root / name).mkdir()
        cg.AGENT_DIR = str(root / "agent")
        cg.WORKSPACE = str(root / "workspace")
        cg.AUDIT_DIR = str(root / "audit")
        cg.STATE_FILE = str(root / "agent/state.json")
        cg.LOG_FILE = str(root / "agent/agent.log")
        cg.POLICY_FILE = str(root / "agent/policies.json")
        cg.EVENTS_FILE = str(root / "audit/events.jsonl")
        cg.EXPORT_FILE = str(root / "audit/export.json")
        cg.LEGACY_EVENTS_FILE = str(root / "agent/events.jsonl")
        cg.PRE_RESTORE_TMP = str(root / "pre-restore.json")
        cg.PRE_RESTORE_IMPORTED = str(root / "pre-restore.imported.json")
        cg.SPRITE_ENV = str(root / "no-native-sprite-binary")
        cg.DEFAULT_POLICY["protected_paths"] += [cg.AGENT_DIR, cg.AUDIT_DIR]
        # A harmless stand-in proves the existing tests' protected-write
        # assertion against real isolated file content.
        (root / "agent/server.py").write_text("# protected offline fixture\n", encoding="utf-8")
        original_urlopen = urllib.request.urlopen

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

        def loopback_only(request, *args, **kwargs):
            url = request.full_url if hasattr(request, "full_url") else request
            parsed = urlsplit(url)
            if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
                raise urllib.error.URLError("external HTTP forbidden in offline CI")
            # Explicitly disable ambient HTTP proxies.
            return opener.open(request, *args, **kwargs)

        urllib.request.urlopen = loopback_only
        ok = True
        total = 0
        try:
            # Some legacy Sprite tests replace connector functions in-place.
            # Restore original functions between modules to avoid fixture leakage.
            originals = {name: getattr(cg, name) for name in
                         ("connector_discover", "connector_find", "connector_call", "_http_json")}
            for name in ("test_guard", "test_v2", "test_v3", "test_policy_model"):
                for key, value in originals.items():
                    setattr(cg, key, value)
                cg._connector_cache.update({"ts": 0, "data": None})
                module = importlib.import_module(name)
                module.TEST_DIR = str(root / name)
                all_tests = list(flatten(unittest.defaultTestLoader.loadTestsFromModule(module)))
                offline = [t for t in all_tests if t.id() not in EXTERNAL]
                total += len(offline)
                for t in all_tests:
                    if t.id() in EXTERNAL:
                        print(f"EXCLUDED {t.id()}: {EXTERNAL[t.id()]}", flush=True)
                result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(offline))
                ok = ok and result.wasSuccessful()
            print(f"Offline verification: {total} selected tests; {len(EXTERNAL)} native/live tests explicitly excluded.")
        finally:
            urllib.request.urlopen = original_urlopen
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
