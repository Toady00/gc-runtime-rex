import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
import uuid
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
ASSETS = REPO / "assets"
OP = ASSETS / "gc-runtime-rex"
sys.path.insert(0, str(ASSETS))
from gc_rex import terminal
from gc_rex.machine import machine_id
from gc_rex.runtime import ARITY, EXITED_GRACE, MAX_UNRESOLVED, ORPHAN_GRACE, STARTUP_NOTE, check_launch_pipe
from gc_rex.support import Budget, Failure, Store, digest


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="t")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        sock = self.root / "s"
        listener.bind(str(sock))  # Filesystem fixture only; the CLI double never connects.
        # Use the same interpreter as unittest, independent of the invoking shell.
        fake = self.root / "fake rex"
        fake.write_text(f"#!{sys.executable} -B\n" + (REPO / "tests/fake_rex.py").read_text().split("\n", 1)[1])
        fake.chmod(0o700)
        self.env = {"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
                    "HOME": "/nonexistent", "GC_EXEC_CITY_PATH": str(self.root),
                    "GC_EXEC_STATE_DIR": str(self.root / "state"), "GC_REX_BIN": str(fake),
                    "GC_REX_SOCKET": str(sock), "REX_BLOCK": "do-not-target",
                    "GC_INSTANCE_TOKEN": "do-not-forward"}

    def op(self, *args, data=b"", code=0):
        result = subprocess.run([str(OP), *args], input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=self.env, timeout=10)
        self.assertEqual(result.returncode, code, result.stderr.decode())
        return result.stdout

    def start(self, name="box", code=0, **cfg):
        return self.op("start", name, data=json.dumps(cfg).encode(), code=code)

    def split(self, op, name="box", code=0, **cfg):
        return self.op(op, name, data=json.dumps(cfg).encode(), code=code)

    def test_reserved_name_and_launch_identity(self):
        ids = {"GC_RUNTIME_EPOCH": "7", "GC_CONTINUATION_EPOCH": "3", "GC_INSTANCE_TOKEN": "first"}
        cfg = dict(fresh_only=True, env=dict(ids, SECRET="not-persisted"), nudge="never type",
                   pre_start=["echo prepare >> steps"], session_setup=["echo setup >> steps"])
        self.split("provision", **cfg)
        original = self.state_row().read_bytes()
        self.assertNotIn(b"not-persisted", original)
        self.assertFalse((self.root / "calls").exists())
        self.assertEqual(self.op("is-running", "box"), b"false\n")
        self.assertEqual(json.loads(self.op("program-status", "box")), {"state": ""})
        source = self.root / "prepared"
        source.write_text("prepared")
        self.op("copy-to", "box", str(source), "staged")
        self.assertEqual((self.root / "staged").read_text(), "prepared")
        self.assertEqual(self.op("list-running", ""), b"")
        self.refusal("gone", "nudge", "box", data=b"early")
        for key, value in ids.items():
            self.assertEqual(self.op("get-meta", "box", key), value.encode())
        for op in ("start", "provision"):
            self.split(op, code=73, **cfg)
        self.assertEqual(original, self.state_row().read_bytes())
        self.split("launch", **cfg)
        self.assertEqual(self.op("is-running", "box"), b"true\n")
        self.assertEqual((self.root / "steps").read_text(), "prepare\nsetup\n")
        self.assertNotIn("paste", self.block())
        self.assertNotIn("keys", self.block())
        old = set(self.backend()["blocks"])
        for op in ("start", "provision", "launch"):
            self.split(op, code=73, fresh_only=True, env={"GC_INSTANCE_TOKEN":"other"})
        self.assertEqual(set(self.backend()["blocks"]), old)
        for key, value in ids.items():
            self.assertEqual(self.op("get-meta", "box", key), value.encode())
            self.op("set-meta", "box", key, data=(value + "0").encode())
        self.split("launch", env={"GC_INSTANCE_TOKEN":"second"}, nudge="also ignored")
        self.assertTrue(old.isdisjoint(self.backend()["blocks"]))
        self.assertEqual(len(self.backend()["blocks"]), 1)
        self.assertNotIn("paste", self.block())
        for key, value in zip(ids, (b"70", b"30", b"second")):
            self.assertEqual(self.op("get-meta", "box", key), value)
        self.op("stop", "box")
        for key in ids:
            self.assertEqual(self.op("get-meta", "box", key), b"")

    def test_reservation_contention_stop_and_failed_launch(self):
        p = subprocess.Popen([str(OP), "provision", "box"], env=self.env, stdin=subprocess.PIPE)
        self.addCleanup(self.reap, p)
        p.stdin.write(b'{"pre_start":["touch held; while [ ! -f release ]; do sleep 0.05; done"]}')
        p.stdin.close()
        p.stdin = None
        until = time.monotonic() + 3
        while not (self.root / "held").exists() and time.monotonic() < until:
            time.sleep(0.01)
        self.assertTrue((self.root / "held").exists())
        for op in ("start", "provision", "launch"):
            self.split(op, fresh_only=True, code=73)
        (self.root / "release").touch()
        self.assertEqual(p.wait(timeout=3), 0)
        self.op("stop", "box")
        self.assertFalse(list(self.state_dir().glob("*.orphan")))
        self.split("launch", code=1)
        self.split("provision", code=1, pre_start=["exit 1"])
        self.split("provision", fresh_only=True)
        self.patch_backend(new_block={"exit": {"exit_code": 1}})
        self.split("launch", code=1)
        self.assertEqual(self.backend()["blocks"], {})
        self.op("stop", "box")

    def test_relaunch_refuses_replaced_child(self):
        self.split("provision")
        self.split("launch")
        self.patch_block(pid=202)
        before = self.backend()
        self.split("launch", code=1)
        self.assertEqual(before, self.backend())

    def test_split_queued_readiness(self):
        self.split("provision")
        self.patch_backend(new_block={"screen": "❯ ", "track_first_capture": True, "canonical": True})
        self.split("launch", ready_prompt_prefix="agent> ", ready_delay_ms=90000)
        self.refusal("busy", "nudge", "box", data=b"first")
        self.op("set-meta", "box", "GC_READY_PROMPT_PREFIX", data="❯ ".encode())
        self.patch_block(screen="Trust this folder?")
        self.refusal("pending_interaction", "nudge", "box", data=b"first")
        self.patch_block(screen="❯ draft")
        self.refusal("pending_interaction", "nudge", "box", data=b"first")
        self.assertNotIn("paste", self.block())
        self.patch_block(screen="❯ ")
        before = time.time()
        self.op("nudge", "box", data=b"first")
        self.assertGreaterEqual(self.block()["pasted_at"] - before, 0.4)
        self.assertEqual(self.block()["paste"], ["first"])
        self.split("launch", ready_delay_ms=1400)
        self.op("set-meta", "box", "GC_READY_PROMPT_PREFIX", data="❯ ".encode())
        self.refusal("busy", "nudge", "box", data=b"delayed")
        time.sleep(1.4)
        self.op("nudge", "box", data=b"delayed")
        self.split("launch")
        self.op("set-meta", "box", "GC_READY_PROMPT_PREFIX", data="❯ ".encode())
        self.patch_block(program_status=[{"state":"idle", "owner":{"pid":999,"name":"test-agent"}}])
        self.refusal("busy", "nudge", "box", data=b"wait")
        self.patch_block(program_status=[{"state":"idle", "owner":{"pid":101,"name":"test-agent"}}])
        self.op("nudge", "box", data=b"idle")
        self.split("launch")
        self.patch_block(canonical=False, bracketed=True)
        self.op("nudge", "box", data=b"raw")
        self.assertGreaterEqual(self.block()["pasted_at"] - self.block()["first_capture"], 0.4)

    def test_legacy_handshake_retry(self):
        self.start(ready_prompt_prefix="prompt> ", nudge="once")
        self.op("protocol")
        self.split("provision", code=73)
        self.start(code=73, nudge="once")
        self.assertEqual(len(self.backend()["blocks"]), 1)
        self.assertEqual(self.block()["paste"], ["once"])

    def test_prefixless_ready(self):
        frame = "history\n┃\n┃  {}\n┃\n┃  Build  GPT-5  OpenAI\n╹▀▀▀▀▀▀▀\ntab agents  ctrl+p commands"
        for delay, screen in ((0, frame), (0, "{}"), (150, "{}")):
            with self.subTest(delay=delay, screen=screen):
                self.patch_backend(new_block={"screen": screen.format(""), "canonical": bool(delay),
                                              "track_first_capture": True})
                self.split("provision")
                self.split("launch", ready_delay_ms=delay, process_names=["opencode"])
                self.op("set-meta", "box", "GC_READY_PROMPT_PREFIX", data="❯ ".encode())
                self.patch_block(screen=screen.format("unfinished draft"))
                self.refusal("pending_interaction", "nudge", "box", data=b"hello")
                self.assertNotIn("paste", self.block())
                self.patch_block(screen=screen.format(""), post_paste_screen=screen.format("hello"))
                before = time.monotonic()
                self.op("nudge", "box", data=b"hello")
                self.assertGreaterEqual(time.monotonic() - before, 0.9)
                self.assertEqual(self.block()["paste"], ["hello"])
                self.assertEqual(len(self.block()["keys"]), 1)
                self.op("stop", "box")

    def test_rendered_paste(self):
        self.start(ready_prompt_prefix="❯ ")
        cases = [("x" * 160, "x" * 130 + "\n" + "x" * 30), ("hi ", "hi"),
                 ("one\n  two\n\nthree\n", "one\n  two\n\nthree"),
                 ("one\ntwo\nthree", "[Pasted text #1 +2 lines]"),
                 ("one\ntwo\nthree", "[Pasted ~3 lines]")]
        for text, echo in cases:
            with self.subTest(echo=echo):
                self.patch_block(screen="❯ ", post_paste_screen="❯ " + echo + "\n? for shortcuts")
                self.op("nudge", "box", data=text.encode())
        self.assertEqual(self.block()["paste"], [text for text, _ in cases])
        self.assertEqual(len(self.block()["keys"]), len(cases))

    def test_changed_echo(self):
        for echo in ("one\ntwo extra\nthree", "[Pasted text #1 +2 lines] draft", "[Pasted text #1 +9 lines]",
                     "[Pasted text #1 +2 lines]\nTrust this folder?", "onetwothree"):
            with self.subTest(echo=echo):
                self.patch_backend(new_block={"screen": "❯ ", "post_paste_screen": "❯ " + echo})
                self.start(ready_prompt_prefix="❯ ")
                for _ in range(2):
                    self.refusal("unconfirmed", "nudge", "box", data=b"one\ntwo\nthree")
                self.assertEqual(self.block()["paste"], ["one\ntwo\nthree"])
                self.assertNotIn("keys", self.block())
                self.op("stop", "box")

    def test_abandoned_reservation(self):
        self.split("provision", env={"GC_INSTANCE_TOKEN": "owner"})
        path = self.state_row()
        self.split("provision", code=73)
        self.start(code=73)
        self.split("launch", env={"GC_INSTANCE_TOKEN": "other"}, code=73)
        self.assertEqual(self.op("get-meta", "box", "GC_INSTANCE_TOKEN"), b"owner")
        stale = time.time() - 600
        os.utime(path, (stale, stale))
        self.split("provision", code=73, fresh_only=True)
        self.split("provision", env={"GC_INSTANCE_TOKEN": "next"})
        self.split("launch", env={"GC_INSTANCE_TOKEN": "owner"}, code=73)
        self.assertEqual(self.op("get-meta", "box", "GC_INSTANCE_TOKEN"), b"next")
        os.utime(path, (stale, stale))
        self.start()
        self.assertEqual(len(self.backend()["blocks"]), 1)

    def test_killed_create_recovery(self):
        self.patch_backend(hold_create=True)
        p = self.starting({})
        until = time.monotonic() + 4
        while not (self.root / "created").exists() and time.monotonic() < until:
            time.sleep(0.01)
        self.assertTrue((self.root / "created").exists())
        p.kill()
        p.communicate(timeout=3)
        old = set(self.backend()["blocks"])
        self.assertEqual(len(old), 1)
        self.assertNotIn("pid", json.loads(self.state_row().read_bytes()))
        self.start(code=73, fresh_only=True)
        self.patch_backend(hold_create=False)
        self.start()
        self.assertTrue(old.isdisjoint(self.backend()["blocks"]))
        self.assertEqual(len(self.backend()["blocks"]), 1)
        self.assertFalse(list(self.state_dir().glob("*.orphan")))

    def test_abandoned_ready_receipt_does_not_replace_agent(self):
        self.start()
        path = self.state_row()
        row = json.loads(path.read_bytes())
        receipt = {key: row[key] for key in ("pid", "block_id", "session_id")}
        receipt["ready"] = True
        path.with_name(row["launch"] + ".receipt").write_text(json.dumps(receipt))
        row.pop("pid")
        path.write_text(json.dumps(row))
        before = self.backend()
        self.patch_block(pid=999)
        self.start(code=1)
        self.assertEqual(self.block()["pid"], 999)
        self.patch_backend(**before)
        self.start(code=73)
        self.assertEqual(self.backend(), before)
        self.assertEqual(self.op("is-running", "box"), b"true\n")

    def test_prefixless_unknown_screen_is_not_an_empty_panel(self):
        self.split("provision")
        self.split("launch", process_names=["opencode"])
        for screen in ("working directory", "┃\n┃\n┃  unfinished\n┃\n┃  Build  Model\n╹▀▀▀▀",
                       "┃\n┃  Ask anything… \"example\"\n┃\n┃  Build  Model\n╹▀▀▀▀",
                       "┃\n┃\n┃\n┃  Build  Model\n╹▀▀▀▀\nTrust this folder?"):
            self.patch_block(screen=screen)
            self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        self.assertNotIn("paste", self.block())
        self.assertNotIn("keys", self.block())

    def test_interrupt_recovery(self):
        self.start(ready_prompt_prefix="prompt> ")
        for i in range(2):
            self.patch_block(lose_submit_reply=True)
            self.refusal("unconfirmed", "nudge", "box", data=b"reminder")
            self.patch_block(lose_submit_reply=False)
            self.op("interrupt", "box")
            self.refusal("unconfirmed", "nudge", "box", data=b"reminder")
            self.op("nudge", "box", data=f"next {i}".encode())
            self.assertFalse(json.loads(self.state_row().read_bytes()).get("unresolved_inputs"))
        self.assertEqual(self.block()["paste"], ["reminder", "next 0", "reminder", "next 1"])

    def test_full_retry_history_does_not_evict_an_uncertain_send(self):
        self.start(ready_prompt_prefix="prompt> ")
        row = json.loads(self.state_row().read_bytes())
        row["unresolved_inputs"] = [digest(str(i)) for i in range(MAX_UNRESOLVED)]
        row["input_pending"] = {"digest": digest("last"), "unsubmitted": True}
        self.state_row().write_text(json.dumps(row))
        self.refusal("pending_interaction", "nudge", "box", data=b"new")
        self.refusal("unconfirmed", "nudge", "box", data=b"0")
        self.assertNotIn("paste", self.block())
        self.op("interrupt", "box")
        self.refusal("unconfirmed", "nudge", "box", data=b"0")
        self.refusal("unconfirmed", "nudge", "box", data=b"last")
        self.op("nudge", "box", data=b"new")
        self.op("nudge", "box", data=b"0")
        self.assertEqual(self.block()["paste"], ["new", "0"])

    def test_legacy_prefixless_delay(self):
        self.patch_backend(new_block={"screen": "", "canonical": True, "post_paste_screen": "hello"})
        self.start(nudge="hello", ready_delay_ms=100)
        self.assertEqual(self.block()["paste"], ["hello"])
        self.assertEqual(len(self.block()["keys"]), 1)
        self.patch_block(screen="", post_paste_screen="next")
        self.op("nudge", "box", data=b"next")
        self.assertEqual(self.block()["paste"], ["hello", "next"])

    def test_legacy_pending_recovery(self):
        self.start(ready_prompt_prefix="prompt> ")
        for marker in (True, "unsubmitted"):
            row = json.loads(self.state_row().read_bytes())
            self.state_row().write_text(json.dumps(dict(row, input_pending=marker)))
            self.refusal("unconfirmed", "nudge", "box", data=b"unknown")
            self.op("interrupt", "box")
            self.patch_block(screen="prompt> draft")
            self.refusal("pending_interaction", "nudge", "box", data=b"new")
            self.patch_block(screen="prompt> ")
            self.op("nudge", "box", data=b"new")
        self.assertEqual(self.block()["paste"], ["new", "new"])

    def refusal(self, word, *args, data=b""):
        out = self.op(*args, data=data, code=80)
        self.assertEqual(out, ('{"outcome":"' + word + '"}\n').encode())

    def test_driving_outcomes(self):
        self.start()
        for args in (("nudge", "box"), ("interrupt", "box"), ("send-keys", "box", "Esc"),
                     ("clear-scrollback", "box")):
            with self.subTest(args=args):
                self.patch_backend(error=4)
                self.refusal("unavailable", *args, data=b"secret")
                self.patch_backend(error=0)
                self.patch_block(exit={"exit_code": 0})
                self.refusal("gone", *args, data=b"secret")
                self.patch_block(exit=None)
        self.assertNotIn("paste", self.block())
        self.assertNotIn("keys", self.block())
        self.assertNotIn("screen", self.block())
        self.refusal("rejected", "nudge", "box", data=b"secret\x1b")
        self.refusal("rejected", "nudge", "box", data=b"\xff")
        self.refusal("rejected", "send-keys", "box", "Enter", "unknown")
        self.assertNotIn("keys", self.block())

    def test_initial_draft_guard(self):
        self.patch_backend(new_block={"screen": "❯ my unfinished text\n"})
        self.start(ready_prompt_prefix="❯ ", nudge="secret")
        self.assertTrue(self.op("get-meta", "box", STARTUP_NOTE))
        for screen in ("❯ draft", "❯ \nwrapped text", "❯ Try a suggestion", "❯ │draft│", "❯ │",
                       "other> ", "❯ draft\n› ", "❯ draft\n● ", "unknown", ""):
            with self.subTest(screen=screen):
                self.patch_block(screen=screen)
                self.refusal("pending_interaction", "nudge", "box", data=b"secret")
        self.patch_block(screen="❯ ", program_status=[{"state": "working", "owner": {"pid": 101, "name": "test-agent"}}])
        self.refusal("busy", "nudge", "box", data=b"secret")
        self.assertNotIn("paste", self.block())
        self.assertNotIn("keys", self.block())
        self.patch_block(program_status=[], post_paste_screen="❯ secret + human draft")
        self.refusal("unconfirmed", "nudge", "box", data=b"secret")
        self.assertNotIn("keys", self.block())

    def test_placeholder_styles(self):
        # Rex preview.25 format(extra_cursor=true), including its CRLF
        # padding and final cursor position in the active 50-row screen.
        codex = "Improve documentation in @filename"
        gemini = "Type your message or @path/to/file"
        claude = 'Try "write a test for <filepath>"'
        dim = "\x1b[0m\x1b[2m"
        reset = "\x1b[0m"
        reverse = reset + "\x1b[7m"
        for prefix, left, text, styled, right, col in (
            ("› ", "› ", codex, dim + codex, "", 3),
            ("> ", "│ > ", gemini, dim + "\x1b[38;5;245m" + gemini, " │", 5),
            ("> ", "│ > ", "  " + gemini, reverse + " " + reset + "\x1b[38;2;175;175;175m " + gemini, " │", 5),
            ("❯ ", "❯\u00a0", claude, dim + claude, "", 3),
            ("❯ ", "❯\u00a0", claude, reverse + "T" + dim + claude[1:], "", 3),
        ):
            with self.subTest(styled=styled):
                self.split("provision")
                self.split("launch", ready_prompt_prefix=prefix)
                try:
                    screen = left + text + right + "\n"
                    vt = left + styled + reset + right + "\r\n" * 49 + f"\x1b[1;{col}H"
                    plain = screen.rstrip("\n") + "\r\n" * 49 + f"\x1b[1;{col}H"
                    self.patch_block(screen=screen, vt=plain)
                    self.refusal("pending_interaction", "nudge", "box", data=b"hello")
                    self.assertNotIn("paste", self.block())
                    self.patch_block(vt=vt, post_paste_screen=left + "hello" + right)
                    self.op("nudge", "box", data=b"hello")
                    self.assertEqual(self.block()["paste"], ["hello"])
                    self.assertEqual([key["key"] for key in self.block()["keys"]], ["enter"])
                finally:
                    self.op("stop", "box")

    def test_placeholder_guard(self):
        self.start(ready_prompt_prefix="› ")
        text = "Improve documentation in @filename"
        plain = "› " + text
        dim = "› \x1b[0m\x1b[2m" + text + "\x1b[0m"
        end = "\r\n" * 49 + "\x1b[1;3H"
        self.patch_block(screen=plain)  # format unavailable
        self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        for body in (plain, dim.replace("Improve", "Improve\x1b[0m"),
                     dim.replace("Improve", "\x1b[0mI\x1b[2mmprove"),
                     dim.replace("[2m", "[38;5;2m"), dim.replace("[2m", "[38;2;128;128;128m"),
                     dim + " typed", dim + "\r\nTrust this folder?", dim.replace(text, "my draft")):
            with self.subTest(body=body):
                self.patch_block(screen=plain, vt=body + end)
                self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        for cursor in ("", "\x1b[1;4H", "\x1b[2;3H", "\x1b[1;3H\x1b[1;6H"):
            self.patch_block(vt=dim + "\r\n" * 49 + cursor)
            self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        self.patch_block(screen="› other", vt=dim + end)
        self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        self.patch_block(screen="history\n" + plain, vt="changed\r\n" + dim + "\r\n" * 48 + "\x1b[2;3H")
        self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        self.patch_block(screen=plain + "\n" + plain, vt=dim + "\r\n" + plain + "\r\n" * 48 + "\x1b[1;3H")
        self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        self.assertNotIn("paste", self.block())
        self.assertNotIn("keys", self.block())

    def test_placeholder_scrollback_and_race(self):
        text = "Improve documentation in @filename"
        screen = "x\n" * 55 + "› " + text + "\n"
        vt = "x\r\n" * 55 + "› \x1b[0m\x1b[2m" + text + "\x1b[0m\x1b[50;3H"
        self.split("provision")
        self.split("launch", ready_prompt_prefix="› ")
        self.patch_block(screen=screen, vt=vt, vt_sequence=[vt, vt, vt.replace("[2m", "[0m")])
        self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        self.assertEqual(self.block()["vt_sequence"], [])
        self.assertNotIn("paste", self.block())
        self.patch_block(post_paste_screen="› hello plus draft")
        self.refusal("unconfirmed", "nudge", "box", data=b"hello")
        self.assertEqual(self.block()["paste"], ["hello"])
        self.assertNotIn("keys", self.block())

    def test_unknown_panel_never_uses_placeholder(self):
        self.start()
        text = "Improve documentation in @filename"
        for screen in ("┃\n┃  " + text + "\n┃\n┃  Build  Model\n╹▀▀▀▀", "› " + text,
                       "┃\n┃\n┃\n┃  unknown draft\n╹▀▀▀▀"):
            self.patch_block(screen=screen, vt="› \x1b[0m\x1b[2m" + text + "\x1b[0m" + "\r\n" * 49 + "\x1b[1;3H")
            self.refusal("pending_interaction", "nudge", "box", data=b"hello")
        self.assertNotIn("paste", self.block())

    def test_prompt_echo_and_partial_key_failure(self):
        self.start()
        self.patch_block(screen="❯ ", post_paste_screen="❯ hello\n? for shortcuts")
        self.op("nudge", "box", data=b"hello")
        self.patch_block(reject_key="escape")
        self.refusal("rejected", "send-keys", "box", "Esc")
        self.assertEqual(self.op("send-keys", "box", "Down", "Esc", code=1), b"")
        self.assertEqual([k["key"] for k in self.block()["keys"]], ["enter", "arrow_down"])

    def test_missing_backend_is_not_gone(self):
        self.start()
        self.env["GC_REX_BIN"] = str(self.root / "missing")
        self.refusal("unavailable", "nudge", "box", data=b"secret")
        self.assertNotIn("paste", self.block())

    def test_cancel_after_write(self):
        for event in ("paste", "key"):
            with self.subTest(event=event):
                self.start(ready_prompt_prefix="prompt> ")
                self.patch_block(hold_event=event)
                p = subprocess.Popen([str(OP), "nudge", "box"], env=self.env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    p.stdin.write(b"secret")
                    p.stdin.close()
                    p.stdin = None
                    until = time.monotonic() + 4
                    while not (self.root / event).exists() and time.monotonic() < until:
                        time.sleep(0.01)
                    self.assertTrue((self.root / event).exists())
                    p.terminate()
                    self.assertEqual(p.communicate(timeout=2), (b'{"outcome":"unconfirmed"}\n', b''))
                    self.assertEqual(p.returncode, 80)
                finally:
                    self.reap(p)
                self.patch_block(hold_event=None)
                self.refusal("unconfirmed", "nudge", "box", data=b"secret")
                self.assertNotIn(b"secret", self.state_row().read_bytes())
                self.assertEqual(self.block()["paste"], ["secret"])
                self.assertEqual(len(self.block().get("keys", [])), int(event == "key"))
                self.op("stop", "box")

    def test_unknown_key_outcomes(self):
        self.start()
        self.patch_block(lose_submit_reply=True, lose_clear_reply=True, lose_interrupt_reply=True)
        for args in (("send-keys", "box", "Enter"), ("interrupt", "box"), ("clear-scrollback", "box")):
            self.assertEqual(self.op(*args, code=1), b"")
        self.assertEqual(len(self.block()["keys"]), 2)
        self.assertEqual(self.block()["screen"], "\n")

    def backend(self):
        return json.loads((self.root / "backend.json").read_text())

    def patch_backend(self, **changes):
        data = self.backend() if (self.root / "backend.json").exists() else {"blocks": {}}
        data.update(changes)
        (self.root / "backend.json").write_text(json.dumps(data))

    def block(self):
        return next(iter(self.backend()["blocks"].values()))

    def patch_block(self, **changes):
        data = self.backend()["blocks"]
        next(iter(data.values())).update(changes)
        self.patch_backend(blocks=data)

    def state_dir(self):
        return next(p for p in (self.root / "state").iterdir() if p.is_dir())

    def state_row(self):
        return next(p for p in self.state_dir().glob("*.json") if p.name != "city.json")

    def starting(self, cfg, budget="4300", name="box"):
        p = subprocess.Popen([str(OP), "start", name], env=dict(self.env, GC_EXEC_DEADLINE_MS=budget),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdin.write(json.dumps(cfg).encode())
        p.stdin.close()
        p.stdin = None
        self.addCleanup(self.reap, p)
        return p

    @staticmethod
    def reap(p):
        if p.poll() is None:
            p.kill()
        p.communicate(timeout=2)

    def test_handshake_needs_no_home_city_or_python(self):
        p = subprocess.run([str(OP), "protocol"], env={"PATH": "/nonexistent"}, capture_output=True, check=True)
        self.assertEqual(json.loads(p.stdout), {"version": 0, "locality": "local", "capabilities": [
            "carrier.ops", "proc.provision", "proc.launch", "input-outcome", "idle-boundary", "report-activity",
            "report-attachment", "program-status", "fs.host"]})

    def test_unsupported_never_reads_stdin(self):
        for op in ("exec", "server-stop", "watch-startup", "attach", "unknown"):
            with self.subTest(op=op):
                with subprocess.Popen([str(OP), op, "box"], stdin=subprocess.PIPE, env=self.env) as p:
                    self.assertEqual(p.wait(timeout=2), 2)

    def test_arity_and_malformed_arguments(self):
        for op in (*ARITY, "send-keys", "protocol"):
            with self.subTest(op=op):
                self.op(op, "a", "b", "c", "d", code=1) if op != "send-keys" else self.op(op, "a", code=1)
        self.op("peek", "box", "x", code=1)
        self.refusal("rejected", "send-keys", "box", "Enter", "unrecognised")
        self.op("start", "box", data=b'{"env":{"KEY":1}}', code=1)

    def test_absent_ops(self):
        for op in ("is-running", "is-attached", "process-alive"):
            self.assertEqual(self.op(op, "box"), b"false\n")
        for op in ("nudge", "clear-scrollback", "interrupt"):
            self.refusal("gone", op, "box")
        for op in ("stop", "get-last-activity"):
            self.assertEqual(self.op(op, "box"), b"")
        for op in ("get-meta", "remove-meta"):
            self.assertEqual(self.op(op, "box", "key"), b"")
        self.refusal("gone", "send-keys", "box", "C-c")
        self.op("copy-to", "box", "/does-not-exist", "")
        self.op("set-meta", "box", "key", code=1)
        self.op("program-status", "box", code=66)
        self.op("peek", "box", "1", code=1)

    def test_lifecycle_metadata_and_listing(self):
        self.start(env={"GC_SESSION_ID": "test-id", "GC_INSTANCE_TOKEN": "token", "SECRET_MARKER": "hidden-value"})
        self.assertEqual(self.op("is-running", "box"), b"true\n")
        self.assertEqual(self.op("get-meta", "box", "GC_SESSION_ID"), b"test-id")
        value = "❯  ".encode() + b"\xff\r\n"
        self.op("set-meta", "box", "GC_READY_PROMPT_PREFIX", data=value)
        self.assertEqual(self.op("get-meta", "box", "GC_READY_PROMPT_PREFIX"), value)
        self.op("remove-meta", "box", "GC_READY_PROMPT_PREFIX")
        self.assertEqual(self.op("get-meta", "box", "GC_READY_PROMPT_PREFIX"), b"")
        self.op("set-meta", "box", "GC_READY_PROMPT_PREFIX", data=value)
        self.assertEqual(self.op("process-alive", "box", data=b"test-agent\n"), b"true\n")
        self.assertEqual(self.op("process-alive", "box", data=b"other\n"), b"false\n")
        self.assertEqual(self.op("list-running", "b"), b"box\n")
        self.assertEqual(self.op("list-running", "a"), b"")
        self.start(code=73)
        self.op("stop", "box")
        self.op("stop", "box")
        self.assertEqual([p.name for p in self.state_dir().glob("*.json")], ["city.json"])
        self.assertEqual(self.op("list-running", ""), b"")
        self.assertEqual(self.op("get-meta", "box", "GC_READY_PROMPT_PREFIX"), b"")
        self.assertNotIn("hidden-value", (self.root / "calls").read_text())

    def test_kept_dead_block_is_recycled_except_fresh_only(self):
        self.start()
        original = next(iter(self.backend()["blocks"]))
        self.patch_block(exit={"exit_code": 0})
        self.assertEqual(self.op("is-running", "box"), b"false\n")
        self.assertEqual(self.op("peek", "box", "1"), b"prompt> \n")
        self.start(code=73, fresh_only=True)
        self.assertIn(original, self.backend()["blocks"])
        self.assertEqual(self.op("list-running", ""), b"")
        self.refusal("gone", "nudge", "box", data=b"must not type")
        self.assertNotIn("paste", self.block())
        self.start()
        self.assertNotIn(original, self.backend()["blocks"])

    def row_for(self, name):
        return self.state_dir() / (digest(name) + ".json")

    def row(self, name):
        return json.loads(self.row_for(name).read_text())

    def exit_block(self, name, **last_exit):
        blocks = self.backend()["blocks"]
        blocks[self.row(name)["block_id"]]["exit"] = last_exit or {"exit_code": -1, "error": "signal: killed"}
        self.patch_backend(blocks=blocks)

    def outlast_grace(self, name):
        row = self.row(name)
        row["exited"] -= EXITED_GRACE + 1
        self.row_for(name).write_text(json.dumps(row))

    def calls(self):
        return [json.loads(line)[0] for line in (self.root / "calls").read_text().splitlines()]

    def test_listing_closes_a_block_whose_program_exited(self):
        # gc closes the bead of a session whose program exited by itself
        # without sending stop, and a pool name is never started again.
        self.start("gone", env={"GC_SESSION_ID": "test-id"})
        self.start("live")
        gone, live = self.row("gone"), self.row("live")
        self.op("program-status", "gone")
        self.op("get-last-activity", "gone")
        sidecars = [self.state_dir() / (gone["launch"] + suffix) for suffix in (".status", ".activity")]
        self.assertTrue(sidecars[1].exists())
        self.exit_block("gone")

        # A listing reads only the names under its prefix.
        self.assertEqual(self.op("list-running", "live"), b"live\n")
        self.assertNotIn("exited", self.row("gone"))

        # gc reads the dead screen on the patrol that finds the program gone.
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertIn("exited", self.row("gone"))
        self.assertEqual(self.op("peek", "gone", "1"), b"prompt> \n")
        self.assertIn(b'"exited":true', self.op("program-status", "gone"))
        before = len(self.calls())
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertEqual(len(self.calls()) - before, 2)  # One read per row while it waits.
        self.assertIn(gone["block_id"], self.backend()["blocks"])
        self.outlast_grace("gone")

        # A cleanup that fails or is not confirmed costs the listing nothing
        # and keeps the record for the next one.
        for fault in ({"lose_close_reply": True}, {"method_error": {"server.status": 4}}):
            with self.subTest(fault=fault):
                self.patch_backend(**fault)
                self.assertEqual(self.op("list-running", ""), b"live\n")
                self.assertTrue(self.row_for("gone").exists())
                self.assertIn(gone["block_id"], self.backend()["blocks"])
                self.patch_backend(**dict.fromkeys(fault))

        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertEqual(list(self.backend()["blocks"]), [live["block_id"]])
        self.assertFalse(self.row_for("gone").exists())
        self.assertFalse(any(path.exists() for path in sidecars))
        self.assertEqual(self.op("is-running", "gone"), b"false\n")
        self.assertEqual(self.op("get-meta", "gone", "GC_SESSION_ID"), b"")
        self.op("program-status", "gone", code=66)
        self.assertEqual(self.op("is-running", "live"), b"true\n")
        self.start("gone")
        self.assertEqual(self.op("list-running", ""), b"gone\nlive\n")

    def two_exited(self):
        """Two exited names past their grace, in the order a listing cleans them up."""
        names = sorted(("one", "two"), key=digest)
        for name in names:
            self.start(name)
            self.exit_block(name, exit_code=0)
        self.env = dict(self.env, GC_REX_EXITED_GRACE="0")
        return names

    def test_listing_does_not_wait_for_a_name_another_op_holds(self):
        held, free = self.two_exited()
        lock = os.open(self.state_dir() / ("name-" + digest(held) + ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.op("list-running", ""), b"")
        finally:
            os.close(lock)
        # Waiting on the first name would have used the time for the second.
        self.assertFalse(self.row_for(free).exists())
        self.assertEqual(list(self.backend()["blocks"]), [self.row(held)["block_id"]])
        self.assertEqual(self.op("list-running", ""), b"")
        self.assertEqual(self.backend()["blocks"], {})

    def test_listing_cleanup_stops_before_the_deadline(self):
        names = self.two_exited()
        self.start("live")
        self.patch_backend(close_delay=5)
        env = self.env
        self.env = dict(env, GC_EXEC_DEADLINE_MS="3000")
        # gc discards the names of a listing that fails.
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.env = env
        self.assertTrue(all(self.row_for(name).exists() for name in names))
        self.assertEqual(len(self.backend()["blocks"]), 3)
        self.patch_backend(close_delay=0)
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertEqual(list(self.backend()["blocks"]), [self.row("live")["block_id"]])

    def test_exited_grace_setting_and_clock(self):
        self.start()
        self.start("live")
        self.exit_block("box")
        # A setting that cannot be read falls back to waiting. It never fails the listing.
        self.env = dict(self.env, GC_REX_EXITED_GRACE="soon")
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertEqual(len(self.backend()["blocks"]), 2)
        first = self.row("box")["exited"]
        self.assertLessEqual(first, time.time())
        # A stamp from a clock that has since stepped back starts the wait again.
        self.row_for("box").write_text(json.dumps(dict(self.row("box"), exited=time.time() + 3600)))
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertLessEqual(self.row("box")["exited"], time.time())
        self.assertEqual(len(self.backend()["blocks"]), 2)
        self.env = dict(self.env, GC_REX_EXITED_GRACE="0")
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertEqual(list(self.backend()["blocks"]), [self.row("live")["block_id"]])
        self.assertFalse(self.row_for("box").exists())

    def test_listing_drops_a_waiting_record_once_its_tab_is_closed_in_rex(self):
        self.start()
        self.exit_block("box")
        self.assertEqual(self.op("list-running", ""), b"")
        self.assertIn("exited", self.row("box"))
        self.patch_backend(blocks={})
        self.assertEqual(self.op("list-running", ""), b"")
        self.assertFalse(self.row_for("box").exists())

    def test_listing_drops_the_record_of_a_tab_closed_in_rex(self):
        self.start("gone", env={"GC_SESSION_ID": "test-id"})
        self.start("live")
        gone, live = self.row("gone"), self.row("live")
        self.op("get-last-activity", "gone")
        activity = self.state_dir() / (gone["launch"] + ".activity")
        self.assertTrue(activity.exists())
        blocks = self.backend()["blocks"]
        del blocks[gone["block_id"]]
        self.patch_backend(blocks=blocks)
        self.assertEqual(self.op("list-running", ""), b"live\n")
        self.assertFalse(self.row_for("gone").exists())
        self.assertFalse(activity.exists())
        self.assertEqual(list(self.backend()["blocks"]), [live["block_id"]])
        self.assertTrue(self.row_for("live").exists())
        self.assertFalse(any(call[:3] == ["api", "call", "block.close"] for call in self.calls()))

    def test_listing_leaves_a_block_it_cannot_prove_ended(self):
        other = "00000000-0000-0000-0000-000000000002"

        def unfinished(row):
            data = json.loads(row.read_text())
            for field in ("pid", "meta"):
                data.pop(field)
            row.write_text(json.dumps(data))
            self.patch_backend(blocks={})

        cases = {
            "exited under another server": lambda row: (self.patch_block(exit={"exit_code": 0}),
                                                        self.patch_backend(instance_id=other)),
            "absent under another server": lambda row: self.patch_backend(blocks={}, instance_id=other),
            "city session gone": lambda row: self.patch_backend(blocks={}, session_id="session:" + str(uuid.uuid4())),
            "replaced child": lambda row: self.patch_block(pid=202),
            "absent before the launch finished": unfinished,
            "server outage": lambda row: self.patch_backend(error=4),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                for name in ("backend.json", "calls"):
                    (self.root / name).unlink(missing_ok=True)
                self.env = dict(self.env, GC_EXEC_STATE_DIR=str(self.root / case), GC_REX_EXITED_GRACE="0")
                self.start()
                blocks = self.backend()["blocks"]
                row = next(p for p in (self.root / case).glob("*/*.json") if p.name != "city.json")
                change(row)
                before = len(self.calls())
                self.op("list-running", "", code=1 if case == "server outage" else 0)
                # It costs what it did before: at most the one read that could not judge it.
                self.assertLessEqual(len(self.calls()) - before, 1)
                self.patch_backend(error=0)
                self.assertTrue(row.exists())
                if "absent" not in case and "gone" not in case:
                    self.assertEqual(self.backend()["blocks"].keys(), blocks.keys())

    def test_listing_keeps_the_record_when_the_server_restarts_before_the_close(self):
        self.start()
        block = self.row("box")["block_id"]
        self.exit_block("box", exit_code=0)
        self.env = dict(self.env, GC_REX_EXITED_GRACE="0")
        # The listing and the cleanup each read the exited block, then the server changes.
        self.patch_backend(restart_after_do=2)
        self.assertEqual(self.op("list-running", ""), b"")
        self.assertNotEqual(self.backend()["instance_id"], "00000000-0000-0000-0000-000000000001")
        self.assertIn(block, self.backend()["blocks"])
        self.assertEqual(self.row("box")["block_id"], block)

    def test_listing_cleanup_decides_on_the_record_under_the_lock(self):
        self.start()
        old = self.row("box")
        self.exit_block("box", exit_code=0)
        self.env = dict(self.env, GC_REX_EXITED_GRACE="0")
        self.patch_backend(do_gate=True)
        listing = subprocess.Popen([str(OP), "list-running", ""], env=self.env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.reap, listing)
        until = time.monotonic() + 8
        while not (self.root / "do_entered").exists():
            self.assertLess(time.monotonic(), until)
            time.sleep(0.01)
        # The name is started again while the listing still holds the old record.
        blocks = self.backend()["blocks"]
        replacement = "block:" + str(uuid.uuid4())
        blocks[replacement] = {}
        self.patch_backend(blocks=blocks, do_gate=False)
        self.row_for("box").write_text(json.dumps(dict(old, block_id=replacement, launch=uuid.uuid4().hex)))
        (self.root / "do_release").touch()
        self.assertEqual(listing.communicate(timeout=8)[0], b"")
        self.assertEqual(listing.returncode, 0)
        self.assertEqual(self.row("box")["block_id"], replacement)
        # The record no longer names the old block, so nothing here may close it.
        self.assertEqual(set(self.backend()["blocks"]), {old["block_id"], replacement})
        self.assertEqual(self.op("list-running", ""), b"box\n")

    def test_process_status_roots_and_incarnations(self):
        def read():
            return json.loads(self.op("program-status", "box"))
        self.start()
        first = read()
        owner = {"pid": 101, "name": "test-agent"}
        nested = {"id": "child", "state": "working", "owner": owner}
        self.patch_block(program_status=[nested, {"state": "new-word", "owner": owner, "msg": "ignore"}])
        self.assertEqual(read(), dict(first, state="new-word"))
        self.patch_block(program_status=[nested, {"state": "idle", "owner": {"pid": 404, "name": "test-agent"}}])
        self.assertEqual(read(), first)
        self.patch_block(exit={"exit_code": 0}, program_status=[{"state": "idle", "owner": owner}])
        self.assertEqual(read(), dict(first, exited=True))
        self.start()
        self.assertNotEqual(read()["incarnation"], first["incarnation"])

    def test_program_status_retires_old_root_after_observed_exec(self):
        self.start()
        def read():
            return json.loads(self.op("program-status", "box"))
        root = {"state": "idle", "owner": {"pid": 101, "name": "test-agent"}, "updated_at": "first"}
        self.patch_block(program_status=[root])
        first = read()
        self.assertEqual(first["state"], "idle")
        # A different image can still have the same name. PID and name alone
        # match the retained report, so the retired-report check must veto it.
        self.patch_block(path="/new/image/test-agent")
        silent = read()
        self.assertEqual(silent["state"], "")
        self.assertNotEqual(silent["incarnation"], first["incarnation"])
        self.patch_block(program_status=[dict(root, updated_at="second")])
        self.assertEqual(read(), dict(silent, state="idle"))

    def test_program_status_foreground_exit_fallback(self):
        self.start(process_names=["test-agent"])
        # A child with this PID is absent, but the terminal wrapper stays up.
        pid = 2147483000
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        fg = {"pid": pid, "name": "test-agent"}
        self.patch_block(foreground=fg, program_status=[{"state": "idle", "owner": fg}])
        first = json.loads(self.op("program-status", "box"))
        self.assertEqual(first["state"], "idle")
        self.patch_block(foreground={"pid": 101, "name": "wrapper"})
        self.assertEqual(json.loads(self.op("program-status", "box")), dict(first, state="", exited=True))

    def test_attachment_owner_and_uncertainty(self):
        self.start()
        self.assertEqual(self.op("is-attached", "box"), b"false\n")
        self.patch_block(size={"owner": "client:own", "desired": []})
        self.assertEqual(self.op("is-attached", "box"), b"true\n")
        self.patch_block(size={"owner": None, "desired": [{"client_id": "client:uncertain"}]})
        self.op("is-attached", "box", code=1)
        self.patch_backend(clients=[{"client_id": "client:uncertain", "connection_state": "connected"}])
        self.assertEqual(self.op("is-attached", "box"), b"true\n")

    def test_peek_activity_clear_and_keys(self):
        self.start()
        self.assertEqual(self.op("peek", "box", "2"), b"two\nprompt> \n")
        self.assertEqual(self.op("peek", "box", "0"), b"one\ntwo\nprompt> \n")
        when = self.op("get-last-activity", "box")
        calls = (self.root / "calls").read_text().count('"capture"')
        self.assertEqual(self.op("get-last-activity", "box"), when)
        self.assertEqual((self.root / "calls").read_text().count('"capture"'), calls)
        self.op("clear-scrollback", "box")
        self.assertEqual(self.op("peek", "box", "10"), b"\n")
        cache = next(self.state_dir().glob("*.activity"))
        cache.write_text(json.dumps(dict(json.loads(cache.read_text()), sample=-10)))
        self.assertNotEqual(self.op("get-last-activity", "box"), when)
        self.op("send-keys", "box", "C-c", "M-Left", "BTab", "Y", "C-S-F2", "Enter")
        self.op("interrupt", "box")
        self.assertEqual([(key["key"], key["mods"], key["text"]) for key in self.block()["keys"]], [
            ("key_c", "ctrl", ""), ("arrow_left", "alt", ""), ("tab", "shift", ""), ("key_y", "shift", "Y"),
            ("f2", "shift+ctrl", ""), ("enter", "", ""), ("key_c", "ctrl", "")])

    def test_chunked_delivery_and_partial_failure(self):
        self.start(nudge="first turn", ready_prompt_prefix="prompt> ")
        for text in ("x" * 4096, "雪" * 34134 + "\ntail"):
            self.op("nudge", "box", data=text.encode())
        box = self.block()
        self.assertEqual("".join(box["paste"]), "first turn" + "x" * 4096 + "雪" * 34134 + "\ntail")
        self.assertTrue(all(len(chunk.encode()) <= 24576 for chunk in box["paste"]))
        self.assertEqual([key["key"] for key in box["keys"]], ["enter"] * 3)
        self.assertGreaterEqual(box["key_at"] - box["pasted_at"], 0.5)
        self.patch_block(reject=True)
        self.refusal("rejected", "nudge", "box", data=b"definitely rejected")
        self.patch_block(reject=False)
        self.op("nudge", "box", data=b"success after rejection")
        self.patch_block(lose_paste_reply=True)
        self.refusal("unconfirmed", "nudge", "box", data=b"may be partial")
        self.patch_block(lose_paste_reply=False)
        self.refusal("unconfirmed", "nudge", "box", data=b"may be partial")
        self.assertEqual(self.block()["paste"], box["paste"] + ["success after rejection", "may be partial"])
        self.op("interrupt", "box")
        self.refusal("unconfirmed", "nudge", "box", data=b"may be partial")
        self.op("nudge", "box", data=b"after interrupt")
        self.assertEqual(self.block()["paste"][-1], "after interrupt")

    def test_refused_paste_does_not_latch_before_sending(self):
        self.start(ready_prompt_prefix="prompt> ")
        self.patch_block(bracketed=False, canonical=True)
        self.refusal("not_sent", "nudge", "box", data=b"a\nb")
        self.refusal("not_sent", "nudge", "box", data=b"a" * 4096)
        self.op("nudge", "box", data=b"safe")
        self.assertEqual(self.block()["paste"], ["safe"])

    def test_plain_screen_timeout_withholds_turn_and_keeps_session(self):
        self.env["GC_EXEC_DEADLINE_MS"] = "3300"
        self.start(nudge="not ready", ready_prompt_prefix="never appears")
        self.assertEqual(self.op("is-running", "box"), b"true\n")
        self.assertNotIn("paste", self.block())
        self.assertIn(b"timeout", self.op("get-meta", "box", STARTUP_NOTE))
        self.assertFalse(list(self.root.glob("state/*/*.handoff")))

    def test_sigterm_rolls_back_started_window(self):
        p = subprocess.Popen([str(OP), "start", "box"], env=self.env, stdin=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        try:
            p.stdin.write(b'{"nudge":"wait","ready_prompt_prefix":"never appears"}')
            p.stdin.close()
            deadline = time.monotonic() + 5
            fixture = self.root / "backend.json"
            while time.monotonic() < deadline:
                try:
                    if fixture.exists() and self.backend()["blocks"]:
                        break
                except ValueError:
                    pass  # The CLI double writes this test fixture in place.
                time.sleep(0.02)
            else:
                self.fail("no test block appeared")
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(timeout=2), 143)
            self.assertEqual(self.backend()["blocks"], {})
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            p.stderr.close()

    def test_backend_absence_vs_outage(self):
        self.start()
        self.patch_backend(error=4)
        self.op("is-running", "box", code=1)
        self.op("is-attached", "box", code=1)
        self.op("program-status", "box", code=1)
        self.op("get-meta", "box", "key", code=1)
        self.op("stop", "box", code=1)
        binary = self.env["GC_REX_BIN"]
        self.env["GC_REX_BIN"] = "/missing/rex"
        self.op("is-running", "box", code=1)
        self.env["GC_REX_BIN"] = binary
        self.patch_backend(error=0, blocks={})
        self.assertEqual(self.op("is-running", "box"), b"false\n")
        self.op("program-status", "box", code=66)
        self.op("stop", "box")

    def test_window_create_definite_failure_leaves_name_reusable(self):
        self.start("other")
        for error in (1, 3, 4):
            with self.subTest(error=error):
                self.patch_backend(create_error=error)
                self.start(code=1, env={"GC_INSTANCE_TOKEN": "must-not-persist"})
                self.assertEqual(self.op("get-meta", "box", "GC_INSTANCE_TOKEN"), b"")
                self.assertEqual(self.op("is-running", "box"), b"false\n")
                self.assertEqual(self.op("list-running", ""), b"other\n")
                self.op("stop", "box")
                self.assertFalse(list(self.state_dir().glob("*.handoff")))
                self.assertEqual(len(list(self.state_dir().glob("*.json"))), 2)
        self.patch_backend(create_error=0)
        self.start()
        self.assertEqual(self.op("list-running", ""), b"box\nother\n")

    def test_city_disappears_after_last_block_or_during_create(self):
        self.patch_backend(auto_empty=True)
        self.start()
        first = self.backend()["session_id"]
        self.op("stop", "box")
        self.assertNotIn("session_id", self.backend())
        self.start()
        second = self.backend()["session_id"]
        self.assertNotEqual(first, second)
        self.patch_backend(lose_city=True, blocks={})
        self.start("late")
        self.assertNotEqual(second, self.backend()["session_id"])

    def test_late_create_reply_does_not_reserve_the_name(self):
        self.patch_backend(lose_reply=True, receipt_delay=0.6)
        self.start(code=1, env={"GC_INSTANCE_TOKEN": "must-not-persist"})
        self.assertFalse(list(self.state_dir().glob("*.handoff")))
        self.assertTrue(list(self.state_dir().glob("*.orphan")))
        self.assertEqual(self.op("list-running", ""), b"")
        self.assertEqual(self.op("get-meta", "box", "GC_INSTANCE_TOKEN"), b"")
        self.patch_backend(lose_reply=False, receipt_delay=0)
        self.op("stop", "box")
        deadline = time.monotonic() + 2
        while not list(self.state_dir().glob("*.receipt")) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(list(self.state_dir().glob("*.receipt")))
        self.start()
        self.assertEqual(len(self.backend()["blocks"]), 1)
        self.assertFalse(list(self.state_dir().glob("*.orphan")))

    def test_lost_create_without_launcher_expires(self):
        self.patch_backend(lost_create_without_launcher=True)
        self.start(code=1)
        orphan = next(self.state_dir().glob("*.orphan"))
        self.op("stop", "box")
        self.assertTrue(orphan.exists())
        old = time.time() - ORPHAN_GRACE - 1
        os.utime(orphan, (old, old))
        self.op("stop", "box")
        self.assertFalse(orphan.exists())
        self.assertEqual(self.backend()["blocks"], {})

    def test_controller_refuses_nonprivate_launch_fd_before_writing(self):
        for pipe_kind in ("regular", "shared"):
            with self.subTest(pipe_kind=pipe_kind):
                self.patch_backend(pipe_kind=pipe_kind)
                result = subprocess.run([str(OP), "start", "box"], input=b"{}", env=self.env,
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"private launch pipe", result.stderr)
                self.assertEqual(self.backend()["blocks"], {})
        with mock.patch("gc_rex.runtime.os.fstat", return_value=SimpleNamespace(
                st_mode=stat.S_IFIFO | 0o600, st_uid=os.geteuid() + 1)):
            with self.assertRaisesRegex(Failure, "private launch pipe"):
                check_launch_pipe(12)

    def test_readers_tolerate_abandoned_pre_create_row(self):
        self.start()
        row_file = self.state_row()
        row = json.loads(row_file.read_text())
        self.op("stop", "box")
        for field in ("block_id", "pid", "meta"):
            row.pop(field)
        # An abandoned attempt must not affect reads. Also model a stale pipe
        # inode left if the launcher itself was killed, not just the controller.
        row_file.write_text(json.dumps(row))
        handoff = self.state_dir() / (row["launch"] + ".handoff")
        os.mkfifo(handoff, 0o600)
        fd = os.open(handoff, os.O_RDONLY | os.O_NONBLOCK)
        try:
            self.assertEqual(os.read(fd, 100), b"")
        finally:
            os.close(fd)
        self.assertEqual(self.op("list-running", ""), b"")
        self.assertEqual(self.op("is-running", "box"), b"false\n")
        self.assertEqual(self.op("get-meta", "box", "GC_SESSION_ID"), b"")
        self.op("program-status", "box", code=66)
        self.op("stop", "box")
        self.assertFalse(handoff.exists())
        self.assertFalse(row_file.exists())
        self.start()

    def test_receipt_mismatch_closes_only_confirmed_window(self):
        self.patch_backend(receipt_mismatch=True)
        self.start(code=1)
        self.assertEqual(self.backend()["blocks"], {})
        self.assertFalse(list(self.state_dir().glob("*.handoff")))

    def test_socket_mismatch_does_not_drive_stored_block(self):
        self.start()
        sock = self.root / "z"
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(sock))
        self.env["GC_REX_SOCKET"] = str(sock)
        self.op("stop", "box", code=1)
        self.refusal("unavailable", "nudge", "box", data=b"untouched")
        self.assertNotIn("paste", self.block())

    def test_restored_block_is_not_owned_by_this_launch(self):
        for changes in ({"pid": 202}, {"server": "00000000-0000-0000-0000-000000000002"}):
            name = "other" if "server" in changes else "box"
            self.start(name)
            block_ids = set(self.backend()["blocks"])
            if "server" in changes:
                self.patch_backend(instance_id=changes["server"])
            else:
                self.patch_block(**changes)
            self.assertEqual(self.op("is-running", name), b"false\n")
            self.assertEqual(self.op("get-meta", name, "GC_STARTUP_PROMPT"), b"")
            self.op("program-status", name, code=66)
            self.refusal("gone", "nudge", name, data=b"untouched")
            self.op("stop", name)
            self.assertEqual(set(self.backend()["blocks"]), block_ids)
            self.assertTrue(all("paste" not in b for b in self.backend()["blocks"].values()))

    def test_city_state_is_stable_across_hostname_changes(self):
        with mock.patch.dict(os.environ, self.env, clear=True):
            with mock.patch("socket.gethostname", return_value="before"):
                before = Store(Budget(1)).root
            with mock.patch("socket.gethostname", return_value="after"):
                self.assertEqual(Store(Budget(1)).root, before)

    def test_symlinked_entry_and_missing_python_or_package(self):
        link = self.root / "runtime with spaces"
        link.symlink_to(OP)
        with_python = subprocess.run([str(link), "is-running", "box"], env=self.env, capture_output=True, timeout=4)
        self.assertEqual((with_python.returncode, with_python.stdout), (0, b"false\n"))
        missing = subprocess.run([str(link), "is-running", "box"], env=dict(self.env, PATH="/nonexistent"),
                                 capture_output=True, timeout=4)
        self.assertEqual(missing.returncode, 1)
        self.assertIn(b"Python", missing.stderr)
        copy = self.root / "incomplete runtime"
        copy.write_bytes(OP.read_bytes())
        copy.chmod(0o700)
        failed = subprocess.run([str(copy), "is-running", "box"], env=self.env, capture_output=True, timeout=4)
        self.assertEqual(failed.returncode, 1)
        self.assertIn(b"runtime package", failed.stderr)

    def test_readers_do_not_wait_for_start_or_same_name_capture(self):
        p = self.starting({"nudge": "hold", "ready_prompt_prefix": "not-present"}, budget="7000")
        until = time.monotonic() + 4
        while time.monotonic() < until:
            if self.op("is-running", "box") == b"true\n":
                break
            time.sleep(0.02)
        else:
            self.fail("launcher never became visible")
        self.patch_block(capture_delay=0.6)
        env = dict(self.env, GC_EXEC_DEADLINE_MS="1000")
        self.env = env
        self.assertEqual(self.op("list-running", ""), b"box\n")
        self.assertEqual(self.op("is-attached", "box"), b"false\n")
        self.assertIn(b"incarnation", self.op("program-status", "box"))
        self.assertEqual(self.op("get-meta", "box", "GC_READY_PROMPT_PREFIX"), b"not-present")
        self.start(code=73)
        self.assertIsNone(p.poll())
        self.env = dict(self.env, GC_EXEC_DEADLINE_MS="10000")
        self.op("stop", "box")
        _, stderr = p.communicate(timeout=2)
        self.assertEqual(p.returncode, 0, stderr)
        self.assertEqual(self.backend()["blocks"], {})

    def test_two_names_in_the_old_bucket_can_start_independently(self):
        first, second = "worker-21", "worker-25"
        self.assertEqual(digest(first)[:2], digest(second)[:2])
        p = self.starting({"nudge": "hold", "ready_prompt_prefix": "not-present"}, budget="7000", name=first)
        until = time.monotonic() + 4
        while self.op("is-running", first) == b"false\n":
            self.assertLess(time.monotonic(), until)
            time.sleep(0.02)
        self.start(second)
        self.assertIsNone(p.poll())
        self.assertEqual(self.op("list-running", "worker-"), b"worker-21\nworker-25\n")
        self.start(first, code=73)
        p.send_signal(signal.SIGTERM)
        p.communicate(timeout=2)
        self.assertEqual(p.returncode, 143)
        self.assertEqual(self.op("list-running", "worker-"), b"worker-25\n")

    def test_tui_prompt_above_footer_with_nbsp_and_border(self):
        self.patch_backend(new_block={"screen": "welcome\n│ ❯\u00a0│\n? for shortcuts\n",
                                      "track_first_capture": True,
                                      "program_status": [{"state": "working", "owner": {"pid": 101, "name": "test-agent"}}]})
        self.env["GC_EXEC_DEADLINE_MS"] = "5500"
        self.start(nudge="first", ready_prompt_prefix="❯ ", ready_delay_ms=90000)
        self.assertEqual(self.block()["paste"], ["first"])
        self.assertEqual(self.block()["keys"][0]["key"], "enter")
        self.assertGreaterEqual(self.block()["pasted_at"] - self.block()["first_capture"], 0.4)

    def test_numbered_menu_or_trust_dialog_withholds_start_and_nudge(self):
        screens = ("Confirm option\n❯ 1. Something\n  2. Cancel\n? for shortcuts\n", "Trust this folder?\n[yes/no]\n")
        for screen in screens:
            with self.subTest(screen=screen):
                self.patch_backend(new_block={"screen": screen})
                self.start(nudge="never choose", ready_prompt_prefix="❯ ")
                self.assertIn(b"dialog or menu", self.op("get-meta", "box", STARTUP_NOTE))
                self.refusal("pending_interaction", "nudge", "box", data=b"never choose")
                self.assertNotIn("paste", self.block())
                self.assertNotIn("keys", self.block())
                self.op("send-keys", "box", "Down")
                self.assertEqual(self.block()["keys"][0]["key"], "arrow_down")
                self.op("stop", "box")

    def test_status_idle_or_fixed_delay_readiness(self):
        for state, delay in (("idle", 0), ("working", 300)):
            self.patch_backend(new_block={"screen": "❯ ", "bracketed": False, "canonical": True,
                                          "program_status": [{"state": state, "owner": {"pid": 101, "name": "test-agent"}}]})
            self.start(nudge="first", ready_delay_ms=delay)
            self.assertEqual(self.block()["paste"], ["first"])
            self.op("stop", "box")

    def test_no_hints_waits_for_raw_bracketed_paste(self):
        self.patch_backend(new_block={"screen": "❯ ", "boot_seconds": 0.45, "program_status": [
            {"state": "working", "owner": {"pid": 101, "name": "test-agent"}}]})
        self.env["GC_EXEC_DEADLINE_MS"] = "5500"
        self.start(nudge="first\nsecond")
        self.assertEqual(self.block()["paste"], ["first\nsecond"])
        self.assertGreaterEqual(self.block()["pasted_at"], self.block()["ready_at"] + 0.4)

    def test_program_exit_during_start_rolls_back_when_nudge_was_required(self):
        self.patch_backend(new_block={"exit": {"exit_code": 1}})
        self.start(code=1, nudge="first")
        self.assertEqual(self.backend()["blocks"], {})

    def test_blocked_osc_and_menu_after_paste_prevent_submit(self):
        self.start()
        self.patch_block(program_status=[{"state": "blocked", "owner": {"pid": 999, "name": "test-agent"}}])
        self.assertEqual(json.loads(self.op("program-status", "box"))["state"], "")
        self.refusal("pending_interaction", "nudge", "box", data=b"untouched")
        self.assertNotIn("paste", self.block())
        self.patch_block(screen="❯ ", program_status=[], post_paste_screen="Do you want to proceed?\n❯ 1. Yes\n  2. No\n")
        self.refusal("unconfirmed", "nudge", "box", data=b"may be staged")
        self.assertEqual(self.block()["paste"], ["may be staged"])
        self.assertNotIn("keys", self.block())

    def test_menu_between_paste_chunks_prevents_second_chunk(self):
        self.start()
        self.patch_block(screen="❯ ", post_paste_screen="Make a choice\n › 1. Yes\n  2. No\n")
        self.refusal("unconfirmed", "nudge", "box", data=b"x" * 24576 + b"second chunk")
        self.assertEqual(self.block()["paste"], ["x" * 24576])
        self.assertNotIn("keys", self.block())

    def test_late_startup_menu_recovers_only_after_empty_composer(self):
        empty = "│ ❯\u00a0│\n⏵⏵ bypass permissions on (shift+tab to cycle) · ← for agents\n"
        self.patch_backend(new_block={"screen": empty, "post_paste_screen": "Choose\n❯ 1. Yes\n  2. No\n",
                                      "screen_after_explicit_enter": "❯ first turn\n? for shortcuts\n"})
        self.start(nudge="first turn", ready_prompt_prefix="❯ ")
        self.assertEqual(self.block()["paste"], ["first turn"])
        self.assertNotIn("keys", self.block())
        self.assertTrue(self.op("get-meta", "box", STARTUP_NOTE))
        self.op("send-keys", "box", "Down", "Enter")
        self.refusal("unconfirmed", "nudge", "box", data=b"first turn")
        self.patch_block(screen="❯ \nwrapped draft\n? for shortcuts\n")
        self.refusal("unconfirmed", "nudge", "box", data=b"first turn")
        self.refusal("pending_interaction", "nudge", "box", data=b"later turn")
        self.assertEqual(self.block()["paste"], ["first turn"])
        self.patch_block(screen=empty)
        self.refusal("unconfirmed", "nudge", "box", data=b"first turn")
        self.op("nudge", "box", data=b"later turn")
        self.refusal("unconfirmed", "nudge", "box", data=b"first turn")
        self.assertEqual(self.block()["paste"], ["first turn", "later turn"])
        self.assertEqual([key["key"] for key in self.block()["keys"]], ["arrow_down", "enter", "enter"])
        self.assertEqual(self.op("get-meta", "box", STARTUP_NOTE), b"")

    def test_lost_submit_reply_stays_pending_even_on_empty_composer(self):
        self.start(ready_prompt_prefix="❯ ")
        self.patch_block(screen="❯ \n", lose_submit_reply=True)
        self.refusal("unconfirmed", "nudge", "box", data=b"first turn")
        self.patch_block(lose_submit_reply=False)
        self.refusal("unconfirmed", "nudge", "box", data=b"first turn")
        self.assertEqual(self.block()["paste"], ["first turn"])
        self.assertEqual([key["key"] for key in self.block()["keys"]], ["enter"])

    def test_sigterm_reaps_ignoring_child(self):
        self.start()
        self.patch_backend(hang=True)
        p = subprocess.Popen([str(OP), "is-running", "box"], env=self.env, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 4
            while not (self.root / "pid").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            pid = int((self.root / "pid").read_text())
            p.send_signal(signal.SIGTERM)
            p.communicate(timeout=2)
            self.assertEqual(p.returncode, 143)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
        finally:
            if p.poll() is None:
                p.kill()
            p.communicate()

    def test_launcher_consumes_file_and_unsets_env(self):
        status, stdout, stderr, receipt = self.launcher(
            command="printf '%s|%s|%s' \"${DROP-unset}\" \"$ADD\" \"${REX_SESSION-unset}\"",
            updates={"DROP": "", "ADD": "hidden-value", "REX_SERVER": "not-for-child"}, strip_rex_env=True)
        self.assertEqual((status, stdout, stderr), (0, b"unset|hidden-value|unset", b""))
        self.assertEqual(receipt["block_id"], "block:test")
        self.assertTrue(receipt["ready"])

    def test_launcher_resolves_block_context(self):
        binary = self.root / "rex"
        binary.write_text('#!/bin/sh\n[ "$*" = "--autostart=false --timeout=2s whoami --json" ] && '
                          '[ "$REX_AUTOSTART" = 0 ] && printf "%s" "$REPLY"\n')
        binary.chmod(0o700)
        ids = {"block_id": "block:test", "session_id": "session:test"}
        for reply in (ids, dict(ids, block_id="other"), dict(ids, session_id="other"), None, []):
            with self.subTest(reply=reply):
                env = {"REX_BLOCK": "block:test", "REX_BIN_DIR": str(self.root), "REPLY": json.dumps(reply)}
                code, out, err, receipt = self.launcher(rex_env=env)
                if reply == ids:
                    self.assertEqual((code, out, err), (0, b"ran", b""))
                    self.assertEqual(receipt["session_id"], ids["session_id"])
                    self.assertTrue(receipt["ready"])
                else:
                    self.assertEqual((code, out, err, receipt), (1, b"", b"Rex launch hand-off failed\n", {}))

    def launcher(self, *, command="printf ran", updates=None, session="session:test", host=None, rex_env=None, **config):
        file = self.root / f"{uuid.uuid4().hex}.handoff"
        args = [sys.executable, "-B", str(ASSETS / "gc_rex/launch.py"), str(file), session, host or machine_id()]
        env = {"DROP": "set", **(rex_env if rex_env is not None else
                                 {"REX_SESSION": "session:test", "REX_BLOCK": "block:test"})}
        p = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            data = dict(uid=os.getuid(), work_dir=str(self.root), env=updates or {}, command=command)
            data.update(config)
            receipt = file.with_suffix(".receipt")
            until = time.monotonic() + 3
            while not receipt.exists() and p.poll() is None and time.monotonic() < until:
                time.sleep(0.01)
            if receipt.exists():
                fd = os.open(file, os.O_WRONLY | os.O_NONBLOCK)
                try:
                    os.write(fd, json.dumps(data).encode() + b"\n")
                finally:
                    os.close(fd)
            out, err = p.communicate(timeout=4)
            if receipt.exists():
                self.assertFalse(file.exists())
            return p.returncode, out, err, json.loads(receipt.read_text()) if receipt.exists() else {}
        finally:
            self.reap(p)
            file.unlink(missing_ok=True)

    def test_launcher_does_not_run_command_on_wrong_uid_host_or_session(self):
        for fields in ({"uid": os.getuid() + 1}, {"host": "another-host"}, {"session": "session:other"}):
            with self.subTest(fields=fields):
                code, out, _, receipt = self.launcher(**fields)
                self.assertEqual((code, out), (1, b""))
                self.assertFalse(receipt.get("ready", False))

    def test_launcher_restores_sigpipe(self):
        code, out, err, _ = self.launcher(command="/usr/bin/yes | /usr/bin/head -n 1")
        self.assertEqual((code, out, err), (0, b"y\n", b""))

    def test_staging_setup_and_copy(self):
        layer = self.root / "layer"
        layer.mkdir()
        (layer / "input").write_text("data")
        work = self.root / "work"
        script = self.root / "setup with spaces"
        script.write_text(f"#!{sys.executable} -B\nfrom pathlib import Path\nPath('shebang').touch()\n")
        script.chmod(0o700)
        self.start(work_dir=str(work), overlay_dir=str(layer), pre_start=["test -f input && touch before"],
                   session_setup=["touch after"], session_setup_script=str(script), session_live=["touch must-not-run"])
        self.assertEqual(sorted(p.name for p in work.iterdir()), ["after", "before", "input", "shebang"])
        self.op("copy-to", "box", str(layer / "input"), "sub/copied")
        self.assertEqual((work / "sub/copied").read_text(), "data")
        self.op("copy-to", "box", str(layer / "input"), "../outside", code=1)
        self.start("pre-failure", code=1, pre_start=["exit 1"])
        self.assertEqual(len(self.backend()["blocks"]), 1)

    def test_tail_does_not_drop_empty_lines_or_carriage_returns(self):
        self.assertEqual(terminal.tail(b"a\nb\r\n\n", 2), b"b\r\n\n")
        self.assertEqual(terminal.tail(b"a\nb", 1), b"b")
        self.assertEqual(terminal.tail(b"\n", 1), b"\n")

    def test_wrapped_dialog_footer_and_history(self):
        dialog = b"Pick an option\nA text field\nEnter to select or Esc\nto cancel\n"
        self.assertEqual(terminal.composer(dialog, "❯ ").kind, "dialog")
        self.assertEqual(terminal.composer(dialog + "❯ \u00a0\n? for shortcuts\n".encode(), "❯ "), terminal.Screen("prompt", True))

    def test_dialog_classifier_requires_live_menu_or_dialog_evidence(self):
        cases = [
            ("1. alpha\n2. beta\n❯ \nEsc to cancel\n", "❯ ", "prompt"),
            ('1. alpha\n2. beta\nThe manual quotes "Do you want to proceed?" and "permission required"\n', "", "plain"),
            ("     1. alpha\n     2. beta\n", "❯ ", "plain"),
            ("> 1. quoted\n2. beta\n", "", "plain"),
            ("❯ 1. a numbered draft\n? for shortcuts\n", "❯ ", "menu"),
            ("❯ 10000. a numbered draft\n", "❯ ", "menu"),
            ("❯ 1. Yes\n\n  2. No\n", "❯ ", "menu"),
            ("  1. Yes\n┃ › 2. No ┃\n", "", "menu"),
            ("Trust this folder?\nYes or no\n", "", "dialog"),
            ("New MCP server found\nUse this and all future MCP servers\n", "", "dialog"),
        ]
        for capture, prefix, expected in cases:
            with self.subTest(capture=capture):
                self.assertEqual(terminal.composer(capture.encode(), prefix).kind, expected)

    def test_numbered_question_with_descriptions_refuses_input(self):
        self.patch_backend(new_block={"screen": "Choose a database\n❯ 1. Postgres\n"
                                                 "     Shared database\n  2. SQLite\n     Local database\n"})
        self.start(nudge="never answer", ready_prompt_prefix="❯ ")
        self.assertTrue(self.op("get-meta", "box", STARTUP_NOTE))
        self.refusal("pending_interaction", "nudge", "box", data=b"never answer")
        self.assertNotIn("paste", self.block())
        self.assertNotIn("keys", self.block())
        self.patch_block(screen="1. Postgres\n2. SQLite\n❯ \n? for shortcuts\n")
        self.op("nudge", "box", data=b"next turn")
        self.assertEqual(self.block()["paste"], ["next turn"])
        self.assertEqual([key["key"] for key in self.block()["keys"]], ["enter"])

    def test_empty_composer_accepts_only_known_footer_rows(self):
        for footer in (
            "⏵⏵ bypass permissions on",
            "⏵⏵ bypass permissions on (shift+tab to cycle) · ← for agents",
            "⏵⏵ accept edits on (shift+tab to cycle) · ← for agents",
            "⏵⏵ don't ask on (shift+tab to cycle)",
            "⏸ manual mode on · ? for shortcuts · ← for agents",
            "? for shortcuts                                      ⚠ 1 warning · f2 to view",
        ):
            with self.subTest(footer=footer):
                self.assertTrue(terminal.composer(f"❯ \n{footer}\n".encode(), "❯ ").empty)
        for draft in (
            "Explain this setting (shift+tab to cycle)",
            "⏵⏵ unknown mode on (shift+tab to cycle)",
            "⏵⏵ bypass permissions on (shift+tab to cycle) plus my notes",
            "⏵⏵ bypass permissions on (shift+tab to cycle) · esc to interrupt",
        ):
            with self.subTest(draft=draft):
                self.assertFalse(terminal.composer(f"❯ \n{draft}\n".encode(), "❯ ").empty)
