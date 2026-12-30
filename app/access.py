"""Who may open a restricted case, and that a closed case stays as it is.

Everybody sees every case, except one with the "restricted" flag (an insider case, for example): only its owner and the people
named on it know that it exists. That includes admins. For everybody else it is not there: no list, search, export or audit
entry shows it, and its address answers like one that never existed.

Two layers, so that a new route is covered without thinking of it:
- guard(): the middleware (auth.py) looks at every request path that names an investigation or a collection.
- hidden(): store.py, and the few places with SQL of their own, leave these investigations out for the signed-in user.

The user comes from a context variable that the middleware sets. Without one it is Sungur itself (worker, hxsync, start-up),
which has to see everything.
"""
import json
from contextlib import contextmanager
from contextvars import ContextVar

_user: ContextVar = ContextVar("sungur_user", default=None)  # None: Sungur itself; "": nobody is signed in
_about: ContextVar = ContextVar("sungur_about", default=None)  # the investigation in the request path, for the audit log
OPEN_WHEN_CLOSED = {("POST", "reopen"), ("DELETE", "")}  # what an admin may still do with a closed case (casefile.py, main.py)


def enter(user):
    _user.set(user or "")
    _about.set(None)


def about():
    return _about.get()


@contextmanager
def system():
    """See everything for a moment. The caller filters what it hands out."""
    token = _user.set(None)
    try:
        yield
    finally:
        _user.reset(token)


def allowed(row, user):
    return not row["restricted"] or (bool(user) and (user == row["owner"] or user in json.loads(row["people"] or "[]")))


def hidden(c):
    """Ids of the investigations the current user must not know of. c: a connection to app.db."""
    user = _user.get()
    if user is None:
        return set()
    return {r["id"] for r in c.execute("SELECT id, owner, people, restricted FROM investigations WHERE restricted = 1 "
                                       "UNION ALL SELECT id, owner, people, 1 FROM restricted_gone") if not allowed(r, user)}


def hidden_words(c):
    """(investigations, texts) that must not appear in a log entry: ids of hidden cases and their collections, names, numbers."""
    ids = hidden(c)
    if not ids:
        return ids, set(), set()
    marks = ",".join("?" * len(ids))
    inside = {r["id"] for r in c.execute(f"SELECT id FROM cases WHERE investigation IN ({marks})", (*ids,))}
    names = {x for r in c.execute(f"SELECT name, number FROM investigations WHERE id IN ({marks})", (*ids,)) for x in r if x}
    return ids, ids | inside, names


def guard(c, method, path):
    """(status, message) when the current user may not do this, else None."""
    parts = [p for p in path.split("/") if len(p) == 12 and p.isalnum()]
    if not parts:
        return None
    marks = ",".join("?" * len(parts))
    rows = c.execute(f"SELECT id AS part, 'investigation' AS what, * FROM investigations WHERE id IN ({marks}) UNION ALL "
                     f"SELECT k.id, 'case', i.* FROM cases k JOIN investigations i ON i.id = k.investigation WHERE k.id IN ({marks})",
                     (*parts, *parts)).fetchall()
    for r in rows:
        if not allowed(r, _user.get()):
            return 404, f"{r['what']} not found"
    if rows:
        _about.set(rows[0]["id"])
    if method in ("GET", "HEAD", "OPTIONS"):
        return None
    for r in rows:
        rest = path.split(r["part"], 1)[1].strip("/")
        if r["status"] == "closed" and not (r["what"] == "investigation" and path.startswith("/api/investigations/")
                                            and (method, rest) in OPEN_WHEN_CLOSED):
            return 409, "this case is closed: an admin has to reopen it first"
    return None
