"""Administration > Detection rules: the SQL check, on/off/level, custom rules, and who may change them.
python -m unittest tests.test_rulebook"""
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import duckdb

os.environ.setdefault("SUNGUR_DATA", tempfile.mkdtemp(prefix="sungur-rulebook-"))
os.environ.setdefault("SUNGUR_ADMIN_PASSWORD", "test-only-not-default")
from fastapi import HTTPException  # noqa: E402

from app import hxstore, rulebook, rulesapi, store  # noqa: E402
from app.pipeline import detect  # noqa: E402

ROLES = {"root": "admin", "ann": "analyst"}
RULE = dict(id="tv-custom-psexec", title="PsExec service", level="high", node="windows_registry_service",
            where="lower(name) = 'psexesvc'", summary="name || ' -> ' || image_path", time="", mitre=["T1569.002"])


def req(user):
    return types.SimpleNamespace(state=types.SimpleNamespace(user=user))


def case_con():
    con = duckdb.connect()
    con.execute("CREATE TABLE svc(row_id BIGINT, name VARCHAR, image_path VARCHAR)")
    con.execute(r"INSERT INTO svc VALUES (1, 'PSEXESVC', 'C:\Windows\PSEXESVC.exe'), (2, 'Spooler', 'spoolsv.exe')")
    return con


def run_own_rules(con):
    found = []
    ctx = types.SimpleNamespace(con=con, nodes=[{"id": "windows_registry_service", "table": "svc", "status": "ok"}],
                                add_run=lambda *a, **k: None, log=lambda *a, **k: None)
    col = types.SimpleNamespace(add=lambda source, title, level, **k: found.append((k["rule_id"], level, k["author"])))
    detect.own_rules(ctx, col)
    return found


class Base(unittest.TestCase):
    def setUp(self):
        store.init()
        hxstore.init()
        rulebook.init()
        with store.db() as c:
            for t in ("rule_settings", "rule_custom", "rule_history", "audit"):
                c.execute(f"DELETE FROM {t}")
        rulebook.clear_cache()
        p = mock.patch.object(rulesapi.auth, "has_role",
                              lambda u, r: rulesapi.auth.ROLES.index(ROLES[u]) >= rulesapi.auth.ROLES.index(r))
        p.start()
        self.addCleanup(p.stop)

    def refused(self, code, fn, *a):
        with self.assertRaises(HTTPException) as e:
            fn(*a)
        self.assertEqual(e.exception.status_code, code)


class Check(Base):
    def test_ordinary_expressions_pass(self):
        for where in ("a LIKE '%x%' AND b NOT ILIKE 'y' AND c IN ('1', '2') AND d IS NOT NULL",
                      "regexp_matches(lower(coalesce(a,'') || b), 'x|y') OR length(substr(c, 1, 3)) > 1",
                      "try_cast(a AS INTEGER) BETWEEN 1 AND 5 AND CASE WHEN b = 1 THEN true ELSE false END",
                      "d > TIMESTAMP '2020-01-01' AND extract(hour FROM d) < 6"):
            rulebook.check_sql({"where": where})

    def test_anything_that_reads_outside_the_table_is_refused(self):
        for where in ("read_text('/etc/passwd') IS NOT NULL",
                      "x IN (SELECT content FROM read_text('/etc/passwd'))",
                      "EXISTS (SELECT 1 FROM other_table)",
                      "getenv('HOME') = 'x'",
                      "current_setting('threads') = '1'",
                      "true) UNION SELECT 1, content, 2 FROM read_text('/etc/passwd') WHERE (true",
                      "true) ORDER BY (1",
                      "true) LIMIT (1",
                      "true) --",
                      "true); DROP TABLE t; --",
                      "repeat('a', 1000000000) = 'a'",
                      "len(list_filter([1], x -> x > 0)) > 0",
                      "a = $1",
                      ""):
            with self.assertRaises(ValueError, msg=where):
                rulebook.check_sql({"where": where})

    def test_summary_and_time_cannot_reshape_the_query(self):
        for field, value in (("summary", "a) AS ts, (b"),
                             ("summary", "'x') AS s FROM read_text('/etc/passwd') --"),
                             ("time", "1) --"),
                             ("time", "(SELECT max(x) FROM y)")):
            with self.assertRaises(ValueError, msg=value):
                rulebook.check_sql({"where": "true", field: value})

    def test_shipped_rules_marked_editable_pass_the_same_check(self):
        shipped = rulebook.bundled()
        self.assertGreater(sum(1 for b in shipped.values() if b["editable"]), 100)
        for b in shipped.values():
            if b["editable"]:
                rulebook.check_sql(b["rule"])


class Tune(Base):
    def test_off_and_shown_again(self):
        rows = [("tv-rule", "tv-a", "A"), ("hayabusa", "id-1", "Sig"), ("velociraptor:hayabusa", "id-1", "Sig"),
                ("chainsaw", "random", "Saw rule"), ("list:lolrmm", "", "RMM tool: x"), ("hayabusa", "id-2", "Noisy")]
        con = duckdb.connect()
        con.execute("CREATE TABLE f(source VARCHAR, rule_id VARCHAR, rule_title VARCHAR)")
        con.executemany("INSERT INTO f VALUES (?,?,?)", rows)

        def hidden():
            sql = rulebook.suppressed_sql("rule_title = 'Noisy'", rulebook.settings())
            return [r[0] for r in con.execute(f"SELECT rule_title FROM f WHERE {sql} ORDER BY ALL").fetchall()]

        self.assertEqual(hidden(), ["Noisy"])
        for source, key in (("tv", "tv-a"), ("hayabusa", "id-1"), ("chainsaw", "Saw rule"), ("list", "lolrmm")):
            rulebook.set_setting(source, key, False, "", "root")
        self.assertEqual(hidden(), ["A", "Noisy", "RMM tool: x", "Saw rule", "Sig", "Sig"])
        rulebook.set_setting("hayabusa", "id-2", True, "", "root")      # hidden by default, switched on here
        rulebook.set_setting("hayabusa", "id-1", None, "", "root")      # back to as shipped
        self.assertNotIn("Noisy", hidden())
        self.assertNotIn("Sig", hidden())

    def test_level_applies_and_does_not_unhide(self):
        rulebook.set_setting("hayabusa", "id-2", None, "critical", "root")
        ctx = types.SimpleNamespace(parsed=Path(tempfile.mkdtemp()))
        col = detect.Collector(ctx)
        col.add("hayabusa", "Noisy", "low", rule_id="id-2")
        col.close()
        self.assertIn('"level": "critical"', col.path.read_text())
        sql = rulebook.suppressed_sql("rule_title = 'Noisy'", rulebook.settings())
        self.assertIn("NOT (FALSE)", sql)


class Custom(Base):
    def test_new_rule_runs_and_can_be_deleted(self):
        rulesapi.save(rulesapi.RuleReq(**RULE, new=True), req("root"))
        self.assertIn(("tv-custom-psexec", "high", "Sungur (custom)"), run_own_rules(case_con()))
        self.refused(409, rulesapi.save, rulesapi.RuleReq(**RULE, new=True), req("root"))
        rulesapi.delete("tv-custom-psexec", req("root"))
        self.assertNotIn("tv-custom-psexec", [f[0] for f in run_own_rules(case_con())])
        with store.db() as c:
            self.assertEqual([r[0] for r in c.execute("SELECT action FROM audit ORDER BY ts")],
                             ["rule saved", "rule deleted"])

    def test_editing_a_shipped_rule_replaces_it_until_reverted(self):
        rid = next(i for i, b in rulebook.bundled().items() if b["editable"])
        shipped = rulebook.bundled()[rid]["rule"]
        rulesapi.save(rulesapi.RuleReq(**{**RULE, "id": rid, "title": "Edited here"}), req("root"))
        mine = [r for r, _, custom in rulebook.tv_rules() if r["id"] == rid]
        self.assertEqual([r["title"] for r in mine], ["Edited here"])
        rulesapi.delete(rid, req("root"))
        self.assertEqual([r["title"] for r, _, _ in rulebook.tv_rules() if r["id"] == rid], [shipped["title"]])

    def test_a_tampered_rule_does_not_run(self):
        rulebook.save_custom({**RULE, "summary": "read_text('/etc/passwd')"}, "root")   # past the API check
        self.assertNotIn("tv-custom-psexec", [f[0] for f in run_own_rules(case_con())])

    def test_a_time_that_is_no_timestamp_is_left_empty(self):
        con = case_con()
        sql = rulebook.compose({"where": "true", "time": "name"}, "svc")
        self.assertEqual({r[1] for r in con.execute(sql).fetchall()}, {None})

    def test_only_admins_change_rules(self):
        self.refused(403, rulesapi.save, rulesapi.RuleReq(**RULE), req("ann"))
        self.refused(403, rulesapi.delete, "tv-custom-psexec", req("ann"))
        self.refused(403, rulesapi.set_setting, rulesapi.SettingReq(source="tv", key="x", enabled=False), req("ann"))
        self.refused(403, rulesapi.test, rulesapi.TestReq(case_id="x", node="y", where="true"), req("ann"))

    def test_refused_sql_is_not_saved(self):
        self.refused(400, rulesapi.save, rulesapi.RuleReq(**{**RULE, "where": "read_text('x') = ''"}), req("root"))
        self.assertEqual(rulebook.custom_rules(), {})

    def test_catalog_lists_and_filters(self):
        rulesapi.set_setting(rulesapi.SettingReq(source="tv", key=next(iter(rulebook.bundled())), enabled=False),
                             req("root"))
        page = rulesapi.rules(source="tv", state="off")
        self.assertEqual(page["total"], 1)
        self.assertGreater(rulesapi.rules(source="tv", q="service")["total"], 0)


if __name__ == "__main__":
    unittest.main()
