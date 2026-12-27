"""Explicit local integration suite. Run with PYTHON_DOTENV_DISABLED=1."""
import os
from contextlib import contextmanager, ExitStack
import socket
import subprocess
from pathlib import Path

import pytest
from pymongo import MongoClient

from .session_workflows import CASES


@contextmanager
def isolated_mongo(directory, initialize=True):
    if os.getenv("PYTHON_DOTENV_DISABLED") != "1":
        pytest.fail("Disable dotenv before running isolated checks")
    from app.core.schema import INDEXES, initialize_indexes, plan
    from app.core.database import db
    executable = Path(__file__).resolve().parents[2] / ".mongodb/server/mongod.exe"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.MonkeyPatch.context() as patch:
        process = subprocess.Popen(
            [str(executable), "--bind_ip", "127.0.0.1", "--port", str(port),
             "--dbpath", str(directory), "--logpath", str(directory / "mongo.log"),
             "--wiredTigerCacheSizeGB", "0.25"])
        try:
            import time
            for _ in range(120):
                assert process.poll() is None, process.returncode
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                        break
                except OSError:
                    time.sleep(0.25)
            with MongoClient("127.0.0.1", port, directConnection=True,
                             serverSelectionTimeoutMS=15000) as client:
                assert client.admin.command("serverStatus")["pid"] == process.pid
                database = client.shadow_integration
                patch.setattr(db, "client", client)
                patch.setattr(db, "database", database)
                if initialize:
                    initialize_indexes(database, INDEXES, apply=True, allow_expiry=True)
                assert all(op == "keep" for _, op, _ in plan(database))
                try:
                    yield database
                finally:
                    from pymongo.errors import AutoReconnect
                    try:
                        client.admin.command("shutdown", force=True, timeoutSecs=1)
                    except AutoReconnect:
                        pass
                    process.wait(timeout=30)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=15)


@pytest.fixture(scope="module")
def local_db(tmp_path_factory):
    with isolated_mongo(tmp_path_factory.mktemp("mongo")) as database:
        yield database


def test_report_restart(tmp_path, monkeypatch):
    from .session_workflows import exercise
    directory = tmp_path / "data"
    directory.mkdir()
    with ExitStack() as stack:
        database = stack.enter_context(isolated_mongo(directory))

        def restart():
            stack.close()
            return stack.enter_context(isolated_mongo(directory, initialize=False))

        exercise(database, "ownership", tmp_path, monkeypatch, restart=restart)


@pytest.mark.parametrize("case", (*CASES, "admin_ownership"))
def test_mongo_workflow(local_db, workflow, case):
    workflow(local_db, case)


@pytest.fixture
def local_server():
    from threading import Thread

    @contextmanager
    def serve(server):
        with server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield server.server_address[1]
            finally:
                server.shutdown()
                thread.join()
    return serve


def test_mail_transport(local_server, monkeypatch):
    from email import policy
    from email.parser import BytesParser
    from socketserver import StreamRequestHandler, TCPServer
    from app.core.config import settings
    from app.services.email_service import send_password_reset_email, send_password_changed_email
    inbox = []

    class Mailbox(StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(5)
            self.wfile.write(b"220 local test\r\n")
            while line := self.rfile.readline():
                if line.startswith(b"quit") or line.startswith(b"QUIT"):
                    self.wfile.write(b"221 bye\r\n")
                    return
                if line.strip().upper() == b"DATA":
                    self.wfile.write(b"354 send\r\n")
                    body = bytearray()
                    while (part := self.rfile.readline()) not in (b".\r\n", b""):
                        body.extend(part)
                    inbox.append(BytesParser(policy=policy.default).parsebytes(body))
                self.wfile.write(b"250 ok\r\n")

    with local_server(TCPServer(("127.0.0.1", 0), Mailbox)) as port:
        for name, value in dict(host="127.0.0.1", port=port, use_tls=False,
                                from_email="sender@example.invalid", username="", password="").items():
            monkeypatch.setattr(settings, "smtp_" + name, value)
        link = "https://example.invalid/reset?token=synthetic"
        address = "test@example.invalid"
        assert send_password_reset_email(address, link, 15)[0]
        assert send_password_changed_email(address)[0]
    assert len(inbox) == 2
    assert all(m["To"] == address for m in inbox)
    for kind in ("plain", "html"):
        assert link in inbox[0].get_body((kind,)).get_content()
        assert link not in inbox[1].get_body((kind,)).get_content()


def test_chat_storage(local_db, local_server, monkeypatch):
    import json
    import importlib
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from app.models.ai import AIAssistantRequest
    from app.services.ai.provider import create_provider
    module = importlib.import_module("app.services.ai.ai_service")

    class Provider(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert self.path == "/v1/chat/completions"
            assert self.headers["Authorization"] == "Bearer synthetic"
            assert data["messages"] and not data["stream"]
            body = json.dumps({"choices": [{"message": {"content": "test response"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with local_server(ThreadingHTTPServer(("127.0.0.1", 0), Provider)) as port:
        provider = create_provider("openai", f"http://127.0.0.1:{port}/v1", "synthetic", "local")
        monkeypatch.setattr(module, "_provider", provider)
        service = module.ai_service
        cid = None
        for _ in range(2):
            response = service.chat(AIAssistantRequest(message="Hello", conversation_id=cid), "local")
            assert response.message == "test response"
            cid = response.conversation_id
        assert len(service.get_conversation_messages(cid, "local")["messages"]) == 4
        assert service.get_conversation_messages(cid, "other") is None
