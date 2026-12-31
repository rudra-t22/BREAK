import itertools

_ids = itertools.count(500)


class Rail:
    """In-memory stand-in for the database tables."""

    def __init__(self):
        self.costumes = {}
        self.fittings = {}
        self.loans = {}
        self.productions = {}
        self.plots = {}
        self.sales = []

    def add(self, table: dict, row: dict) -> dict:
        row["id"] = next(_ids)
        table[row["id"]] = row
        return row

    def costumes_matching(self, size=None, era=None):
        rows = self.costumes.values()
        if size:
            rows = [c for c in rows if c.get("size") == size]
        if era:
            rows = [c for c in rows if c.get("era") == era]
        return list(rows)

    def fittings_for(self, performer_id):
        return [f for f in self.fittings.values() if f["performer_id"] == performer_id]

    def company_has(self, production_id, performer_id) -> bool:
        show = self.productions.get(production_id)
        return bool(show) and performer_id in show.get("company", [])

    def overdue(self, today):
        return [l for l in self.loans.values() if l["due"] < today and not l.get("back")]


rail = Rail()
