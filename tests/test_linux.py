"""Linux collections: journal reader, nested Sungur folders, user activity, lastlog, service logs.
python -m unittest tests.test_linux"""
import datetime as dt
import gzip
import json
import lzma
import os
import struct
import tempfile
import types
import unittest
from pathlib import Path

import duckdb

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-linux-"))
from app.pipeline import Ctx, connections, journal, linux_activity as la, linux_source as ls  # noqa: E402

T0 = 1_790_000_000_000_000   # microseconds


def make_journal(entries, compact=False, per_array=2, break_index=False, xz=False):
    """A small but valid journal file. entries: lists of b"NAME=value"."""
    buf = bytearray(208)
    data = {}

    def add(typ, body, flags=0):
        while len(buf) % 8:
            buf.append(0)
        off = len(buf)
        buf.extend(struct.pack("<BB6xQ", typ, flags, 16 + len(body)) + body)
        return off

    offs = []
    for i, fields in enumerate(entries):
        items = []
        for f in fields:
            if f not in data:
                raw = lzma.compress(f) if xz else f
                data[f] = add(1, bytes(56 if compact else 48) + raw, 1 if xz else 0)
            items.append(data[f])
        body = struct.pack("<QQQ16sQ", i + 1, T0 + i * 1_000_000, 0, b"b" * 16, 0)
        body += b"".join(struct.pack("<I", o) if compact else struct.pack("<QQ", o, 0) for o in items)
        offs.append(add(3, body))
    prev = first = 0
    for k in range(0, len(offs), per_array):
        part = offs[k:k + per_array]
        o = add(6, struct.pack("<Q", 0) + b"".join(struct.pack("<I" if compact else "<Q", x) for x in part))
        if prev:
            struct.pack_into("<Q", buf, prev + 16, 0xFFFFFFF8 if break_index else o)
        first, prev = first or o, o
    while len(buf) % 8:
        buf.append(0)
    buf[:8] = b"LPKSHHRH"
    struct.pack_into("<I", buf, 12, (16 if compact else 0) | (1 if xz else 0))
    struct.pack_into("<Q", buf, 88, 208)
    struct.pack_into("<Q", buf, 152, len(entries))
    struct.pack_into("<Q", buf, 176, first)
    return buf, offs


def entry(i, *more):
    return [b"MESSAGE=line %d" % i, b"_COMM=sshd", b"_PID=%d" % i, b"PRIORITY=6", *more]


class JournalFile(unittest.TestCase):
    def read(self, buf):
        j = journal.Journal(bytes(buf))
        return j, [journal.to_row(*e) for e in j.entries()]

    def test_regular_compact_and_compressed(self):
        for kw in ({}, {"compact": True}, {"xz": True}, {"compact": True, "xz": True}):
            buf, _ = make_journal([entry(i, b"_CMDLINE=sshd -D", b"_EXE=/usr/sbin/sshd") for i in range(5)], **kw)
            j, rows = self.read(buf)
            self.assertEqual([r["body"] for r in rows], [f"line {i}" for i in range(5)], kw)
            self.assertEqual((j.read, j.expected, j.recovered, j.bad_values), (5, 5, 0, 0))
        self.assertEqual((rows[1]["reporter"], rows[1]["pid"], rows[1]["priority"], rows[1]["cmdline"], rows[1]["exe"]),
                         ("sshd", "1", "info", "sshd -D", "/usr/sbin/sshd"))
        self.assertEqual(rows[1]["Content Modification Time"],
                         (dt.datetime(1970, 1, 1) + dt.timedelta(microseconds=T0 + 1_000_000)).isoformat(" ", "microseconds"))

    def test_bytes_that_are_not_text_do_not_end_the_file(self):
        buf, _ = make_journal([entry(0), entry(1, b"WP_OBJECT=\x80\xc0ab"), entry(2)])
        j, rows = self.read(buf)
        self.assertEqual(len(rows), 3)
        self.assertEqual(json.loads(rows[1]["fields"]), {"WP_OBJECT": "\ufffd\ufffdab"})
        self.assertIsNone(rows[0]["fields"])

    def test_damaged_entry_is_skipped_and_counted(self):
        buf, offs = make_journal([entry(i) for i in range(4)])
        buf[offs[1]] = 9   # wrong object type
        j, rows = self.read(buf)
        self.assertEqual([r["pid"] for r in rows], ["0", "2", "3"])
        self.assertEqual((j.read, j.expected, j.damaged), (3, 4, 1))

    def test_entries_behind_a_broken_index_are_found(self):
        buf, _ = make_journal([entry(i) for i in range(6)], break_index=True)
        j, rows = self.read(buf)
        self.assertEqual((len(rows), j.recovered), (6, 4))

    def test_index_that_loops_ends(self):
        buf, _ = make_journal([entry(i) for i in range(2)], per_array=2)
        first, = struct.unpack_from("<Q", buf, 176)
        struct.pack_into("<Q", buf, first + 16, first)
        self.assertEqual(len(self.read(buf)[1]), 2)

    def test_oversized_values_are_refused_before_unpacking(self):
        big = b"\x28\xb5\x2f\xfd" + bytes([0b11100000]) + (1 << 40).to_bytes(8, "little")
        self.assertEqual(journal._zstd_size(big), 1 << 40)
        for data, flag in ((big, journal.ZSTD), ((1 << 40).to_bytes(8, "little") + b"x", journal.LZ4)):
            with self.assertRaisesRegex(journal.Damaged, "too large"):
                journal.unpack(data, flag)
        self.assertEqual(journal._zstd_size(b"\x28\xb5\x2f\xfd" + bytes([0b01100000]) + b"\x01\x00" + b"x"), 257)

    def test_not_a_journal(self):
        for b in (b"", b"LPKSHHRH", b"x" * 300):
            with self.assertRaises(journal.Damaged):
                journal.Journal(b)
        buf, _ = make_journal([entry(0)])
        struct.pack_into("<I", buf, 12, 64)
        with self.assertRaisesRegex(journal.Damaged, "unknown format"):
            journal.Journal(bytes(buf))


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        top = Path(d.name)
        c = self.ctx = types.SimpleNamespace(ext=top, fs=top / "fs", parsed=top / "parsed", con=duckdb.connect(), info={"os": "linux"},
                                             nodes=[], runs=[], warnings=[], stage="linux", log=lambda *a, **k: None)
        c.parsed.mkdir()
        for name in ("load_json", "load_csv", "add_node", "add_run"):
            setattr(c, name, types.MethodType(getattr(Ctx, name), c))
        self.addCleanup(c.con.close)
        self.root = c.fs / "linux"
        self.root.mkdir(parents=True)

    def put(self, rel, data):
        f = self.root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data if isinstance(data, (bytes, bytearray)) else data.encode())
        return f

    def q(self, sql):
        return self.ctx.con.execute(sql).fetchall()


class Stage(Base):
    def test_journal_table_reports_a_shortfall(self):
        good, _ = make_journal([entry(i) for i in range(3)])
        bad, offs = make_journal([entry(i) for i in range(3)])
        bad[offs[2]] = 9
        self.put("var/log/journal/m/system.journal", good)
        self.put("var/log/journal/m/user-1000@1.journal~", bad)
        self.put("var/log/journal/m/other.journal", b"something else")
        self.assertEqual(journal.build(self.ctx, self.root), 5)
        self.assertEqual(self.q("SELECT source, count(*) FROM p_systemd_journal GROUP BY 1 ORDER BY 1"),
                         [("/var/log/journal/m/system.journal", 3), ("/var/log/journal/m/user-1000@1.journal~", 2)])
        self.assertIn("user-1000@1.journal~: 2 of 3 entries read", self.ctx.warnings[0])
        self.assertIn("5 of 6 entries from 2 files", self.ctx.runs[0]["message"])

    def test_run_builds_nodes_and_timeline(self):
        self.put("var/log/journal/m/system.journal", make_journal([entry(i) for i in range(3)])[0])
        self.put("home/ann/.wget-hsts", "# x\ngithub.com\t0\t1\t1781198189\t31536000\n")
        ls.run(self.ctx)
        self.assertEqual(self.ctx.warnings, [])
        nodes = {n["id"]: n for n in self.ctx.nodes}
        self.assertEqual((nodes["systemd_journal"]["count"], nodes["linux_user_activity"]["count"]), (3, 1))
        self.assertEqual(dict(self.q("SELECT node, count(*) FROM timeline GROUP BY 1")),
                         {"systemd_journal": 3, "linux_user_activity": 1})

    def test_nested_sungur_folders(self):
        stats = {}
        inside = ["home/a/sungur/data/cases/0123456789ab/extracted/fs/C/x.log", "srv/data/cases/0123456789ab/logs/plaso.log",
                  "home/a/sungur/data/cases/0123456789ab/extracted/fs/linux/x/cases/ba9876543210/logs/a"]
        outside = ["home/a/cases/0123456789ab/notes.txt", "home/a/cases/smith/extracted/x", "var/log/syslog",
                   "home/a/evidence/0123456789ab"]
        self.assertTrue(all(ls.skip_nested(p.split("/"), 10, stats) for p in inside))
        self.assertFalse(any(ls.skip_nested(p.split("/"), 10, stats) for p in outside))
        self.assertIn("3 files", ls.nested_warning(stats))
        self.assertEqual(sorted(stats["nested"]), ["/home/a/sungur/data/cases/0123456789ab", "/srv/data/cases/0123456789ab"])
        self.assertTrue(ls.skip_nested("home/a/sungur/data/evidence/abcdef012345/x.zip".split("/"), 1, stats))
        self.assertIsNone(ls.nested_warning({}))


class Activity(Base):
    def rows(self):
        la.user_activity(self.ctx, self.root)
        return self.q('SELECT CAST("Event Time" AS VARCHAR), username, kind, item, detail FROM l_user_activity')

    def test_viminfo(self):
        self.put("root/.viminfo", '# c\n:wq\n|2,0,1781190032,,"wq"\n?/x\n|2,1,1781190020,47,"a \\"b\\""\n'
                 '|2,0,1781190040,,>12\n|<"!bash -i"\n|3,1,36,1,1,0,1781190041,"secret","line"\n'
                 "'0  85  9  /etc/passwd\n|4,48,85,9,1781190036,\"/etc/passwd\"\n|4,39,85,9,1781190036,\"/etc/passwd\"\n"
                 "> /etc/hosts\n\t*\t1781190050\t0\n\t\"\t85\t9\n")
        self.assertEqual(self.rows(), [
            ("2026-06-11 15:00:20", "root", "vim search", 'a "b"', None),
            ("2026-06-11 15:00:32", "root", "vim command", "wq", None),
            ("2026-06-11 15:00:36", "root", "vim file", "/etc/passwd", "line 85"),
            ("2026-06-11 15:00:40", "root", "vim command", "!bash -i", None),
            ("2026-06-11 15:00:41", "root", "vim copied or deleted text", "secret line", "register -"),
            ("2026-06-11 15:00:50", "root", "vim file", "/etc/hosts", None)])

    def test_old_viminfo_without_times(self):
        self.put("home/bob/.viminfo", ":wq\n/passwd\n")
        self.assertEqual([r[:4] for r in self.rows()], [(None, "bob", "vim command", "wq"), (None, "bob", "vim search", "passwd")])

    def test_trash_time_is_local(self):
        self.put("etc/timezone", "Europe/Istanbul\n")
        self.put("home/bob/.local/share/Trash/info/a.trashinfo",
                 "[Trash Info]\nPath=/home/bob/my%20file\nDeletionDate=2026-07-22T15:08:20\n")
        self.assertEqual(self.rows(), [("2026-07-22 12:08:20", "bob", "moved to Trash", "/home/bob/my file", None)])

    def test_recent_files_less_and_damaged_file(self):
        self.put("home/bob/.local/share/recently-used.xbel", """<?xml version="1.0"?>
<xbel xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks">
<bookmark href="file:///home/bob/a%20b.py" added="2026-06-04T14:00:00Z" modified="2026-06-04T14:57:49.5Z" visited="2026-06-04T14:57:49Z">
<info><metadata><bookmark:applications><bookmark:application name="gedit" exec="&apos;gedit %u&apos;" count="2"/>
</bookmark:applications></metadata></info></bookmark></xbel>""")
        self.put("home/eve/.local/share/recently-used.xbel", "<!DOCTYPE x [<!ENTITY a 'b'>]><xbel/>")
        self.put("home/bob/.lesshst", '.less-history-file:\n.search\n"token\n.shell\n"id\n')
        self.assertEqual(sorted(self.rows(), key=str), sorted([
            ("2026-06-04 14:57:49.5", "bob", "recent file", "/home/bob/a b.py", "gedit (gedit %u) x2; first added 2026-06-04T14:00:00Z"),
            (None, "bob", "less search", "token", "no time recorded"),
            (None, "bob", "less shell command", "id", "no time recorded")], key=str))
        self.assertIn("/home/eve/", self.ctx.warnings[0])

    def test_time_zone_order(self):
        uac = self.ctx.ext / "uac"
        self.assertEqual(la.host_tz(self.root, uac), (la.UTC, "not found, UTC assumed"))
        self.put("etc/timezone", "Europe/Istanbul\n")   # an out-of-date label
        self.assertEqual(la.host_tz(self.root, uac)[1], "/etc/timezone")
        f = uac / "live_response" / "system" / "timedatectl_status.txt"
        f.parent.mkdir(parents=True)
        f.write_text("   Time zone: UTC (UTC, +0000)\n")
        self.assertEqual((str(la.host_tz(self.root, uac)[0]), la.host_tz(self.root, uac)[1]), ("UTC", "timedatectl"))

    def test_lastlog(self):
        rec = bytearray(292 * 1001)
        struct.pack_into("<i32s256s", rec, 292 * 1000, 1781190032, b"pts/0", b"192.0.2.5")
        self.put("var/log/lastlog", rec)
        self.put("etc/passwd", "ann:x:1000:1000::/home/ann:/bin/bash\n")
        ls.users(self.ctx)
        self.assertEqual(la.lastlog(self.ctx, self.root), 1)
        self.assertEqual(self.q('SELECT CAST("Last Logon" AS VARCHAR), username, uid, terminal, remote_host FROM l_lastlog'),
                         [("2026-06-11 15:00:32", "ann", 1000, "pts/0", "192.0.2.5")])

    def test_service_logs_and_rdp_connections(self):
        self.put("etc/timezone", "Europe/Istanbul\n")
        self.put("var/log/xrdp-sesman.log.1.gz", gzip.compress(
            b"[20260722-14:01:33] [INFO ] ++ created session (access granted): username bob, ip ::ffff:192.0.2.143:59782 - socket: 12\n"
            b"[20260722-14:02:00] [INFO ] AUTHFAIL: user=eve ip=::ffff:203.0.113.9 time=1784714520\n"
            b"[20269922-14:02:00] [INFO ] impossible date\n"))
        self.put("var/log/postgresql/postgresql-18-main.log",
                 "2026-06-04 12:51:00.811 UTC [1] LOG:  starting\n2026-06-04 12:51:01 +03 [2] cape@db ERROR:  syntax error\n\tmore\n")
        self.put("var/log/libvirt/qemu/win10.log", "2026-06-04 13:56:30.530+0000: starting up\nUSER=root \\\n"
                 "2026-06-04T14:01:57.970059Z qemu-system-x86_64: terminating on signal 15\n")
        self.put("var/log/libvirt/qemu/odd.log", "no known format\n")
        self.assertEqual(la.service_logs(self.ctx, self.root), 6)
        self.assertEqual(self.q('SELECT CAST("Event Time" AS VARCHAR), service, level, account, split_part(message, \':\', 1) '
                                "FROM l_service_logs ORDER BY row_id"), [
            ("2026-07-22 11:01:33", "xrdp-sesman", "INFO", "bob", "++ created session (access granted)"),
            ("2026-07-22 11:02:00", "xrdp-sesman", "INFO", "eve", "AUTHFAIL"),
            ("2026-06-04 12:51:00.811", "postgresql", "LOG", None, "starting"),
            ("2026-06-04 09:51:01", "postgresql", "ERROR", "cape@db", "syntax error\n\tmore"),
            ("2026-06-04 13:56:30.53", "libvirt qemu", None, None, "starting up\nUSER=root \\"),
            ("2026-06-04 14:01:57.970059", "libvirt qemu", None, None, "qemu-system-x86_64")])
        self.assertIn("odd.log", self.ctx.warnings[0])
        sql = " UNION ALL ".join(f"SELECT * FROM ({s})" for s in connections.linux_events({"linux_service_logs": "l_service_logs"}))
        self.assertEqual(sorted((r[3], r[6], r[7], r[9]) for r in self.q(sql)),
                         [("failed", "203.0.113.9", None, "eve"), ("success", "192.0.2.143", "59782", "bob")])

    def test_ssh_logons_from_the_journal_only_before_auth_log(self):
        for table in ("s", "j"):
            self.q(f'CREATE TABLE {table}(row_id BIGINT, "Content Modification Time" TIMESTAMP, reporter VARCHAR, body VARCHAR, source VARCHAR)')
        line = "Accepted publickey for ann from 192.0.2.5 port 22 ssh2"
        self.q(f"INSERT INTO j VALUES (1, '2026-06-01', 'sshd', '{line}', '/j'), (2, '2026-10-25', 'sshd', '{line}', '/j')")

        def hits(tabs):
            return self.q("SELECT * FROM (" + " UNION ALL ".join(f"SELECT * FROM ({s})" for s in connections.linux_events(tabs)) + ") ORDER BY 1")
        both = {"syslog_line": "s", "systemd_journal": "j"}
        self.assertEqual(len(hits(both)), 2)                          # syslog without any sshd line
        self.q(f"INSERT INTO s VALUES (1, '2026-10-25', 'sshd', '{line}', '/var/log/auth.log')")
        self.assertEqual([(r[0][:10], r[11]) for r in hits(both)], [("2026-06-01", "journal"), ("2026-10-25", "auth.log")])
        self.assertEqual(len(hits({"systemd_journal": "j"})), 2)


if __name__ == "__main__":
    unittest.main()
