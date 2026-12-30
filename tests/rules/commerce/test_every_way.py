"""A router that is mounted twice can have a check on one way and none on the other: a check
counts only if it is there on every way."""

import json
from pathlib import Path

import pytest

from breaksec.checks.auth import t01_admin, t02_object_owner
from breaksec.checks.commerce import t06_webhooks
from breaksec.checks.commerce._code import functions
from breaksec.checks.commerce._t04_t05_helpers import Helpers
from breaksec.models import Repo

EXPRESS = 'import express from "express";\n'
APP = EXPRESS + 'const app = express();\nimport { router } from "./router";\n'
ROUTER = EXPRESS + "export const router = express.Router();\n"
PACKAGE = json.dumps({"dependencies": {"express": "5", "stripe": "1", "@prisma/client": "5"}})

SIGNED = (
    "const signed = (req, res, next) => "
    "{ req.event = stripe.webhooks.constructEvent(req.body, h, key); next(); };\n"
)
HOOK = 'router.post("/webhook", async (req, res) => { await fulfil(req.body); res.send(); });\n'
CHECKED = 'app.use("/stripe", signed, router);\n'
ALSO_CHECKED = 'app.use("/v2/stripe", signed, router);\n'
OPEN = 'app.use("/open", router);\n'


def repo(server, route):
    files = {
        "package.json": PACKAGE,
        "src/server.ts": APP + server,
        "src/router.ts": ROUTER + route,
    }
    return Repo(Path(), files)


@pytest.mark.parametrize(
    "mounts", [(CHECKED, OPEN), (OPEN, CHECKED), (CHECKED, ALSO_CHECKED, OPEN)]
)
def test_a_webhook_with_one_unchecked_way_is_reported(mounts):
    (finding,) = t06_webhooks.check(repo(SIGNED + "".join(mounts), HOOK))
    assert (finding.path, finding.line) == ("src/router.ts", 3)


@pytest.mark.parametrize("mounts", [(CHECKED,), (CHECKED, ALSO_CHECKED)])
def test_a_webhook_that_is_checked_on_every_way_stays_quiet(mounts):
    assert t06_webhooks.check(repo(SIGNED + "".join(mounts), HOOK)) == []


QUANTITY = (
    'router.post("/order", async (req, res) => { await save(req.body.quantity); res.send(); });\n'
    "async function save(quantity) {\n"
    "  const cost = lamp.price * quantity;\n}\n"
)
LIMITED = (
    "const positive = (req, res, next) => "
    "{ if (!(req.body.quantity > 0)) return res.sendStatus(400); next(); };\n"
)


def in_helpers(mounts):
    files = repo(LIMITED + mounts, QUANTITY)
    helpers = Helpers(files)
    return [f.rule_id for function in functions(files) for f in helpers.look(function)]


def test_a_limit_on_one_way_only_does_not_count():
    assert in_helpers('app.use("/a", positive, router);\napp.use("/b", router);\n')


def test_a_limit_on_every_way_counts():
    assert in_helpers('app.use("/a", positive, router);\napp.use("/b", positive, router);\n') == []


LAMPS = 'router.get("/list", async (req, res) => { res.json(await prisma.lamp.findMany()); });\n'
ONE = (
    'app.get("/lamps/:id", async (req, res) => '
    "{ res.json(await prisma.lamp.findUnique({ where: { id: req.params.id } })); });\n"
)
ADMIN_ONLY = 'app.use("/a", requireAdmin, router);\n'


def test_a_list_with_one_open_way_is_public():
    open_list = repo(ADMIN_ONLY + 'app.use("/b", router);\n' + ONE, LAMPS)
    assert t02_object_owner.check(open_list) == []
    assert t02_object_owner.check(repo(ADMIN_ONLY + ONE, LAMPS))


def test_the_warning_names_too_many_routes():
    many = repo("", 'router.get("/x", (req, res) => 1);\n' * 3_001)
    (warning,) = t01_admin.not_checked(many)
    assert "too many routes" in warning
