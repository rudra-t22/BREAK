"""Fastify's route({...}) in every way to name the handler, and calls no route came out of."""

import pytest
from test_more_server_forms import FASTIFY, URL, repo, urls

from breaksec.checks.auth import t01_admin

BODY = "(request, reply) { await db.user.deleteMany(); }"
ARROW = "async (request, reply) => { await db.user.deleteMany(); }"
CHECK = 'if (request.user?.role !== "admin") return reply.code(403).send({});'


def route(members, method='"DELETE"'):
    return f'{FASTIFY}app.route({{ method: {method}, url: "{URL}", {members} }});\n'


def found(files):
    return [f.rule_id for f in t01_admin.check(files)]


@pytest.mark.parametrize(
    "members",
    [
        f"async handler{BODY}",
        f"handler{BODY}",
        f"async *handler{BODY}",
        f"*handler{BODY}",
        f'"handler": {ARROW}',
        f'["handler"]: {ARROW}',
        f"async 'handler'{BODY}",
        f"handler: {ARROW}",
    ],
)
def test_the_handler_is_read(members):
    files = repo(route(members))
    assert urls(files) == [URL]
    assert found(files) == ["breaksec.t01.admin-without-check"]
    assert t01_admin.not_checked(files) == []


def test_a_handler_written_elsewhere_and_named_by_the_short_form():
    code = f"{FASTIFY}async function handler{BODY}\n"
    files = repo(code + f'app.route({{ method: "DELETE", url: "{URL}", handler }});\n')
    assert found(files) == ["breaksec.t01.admin-without-check"]


def test_a_check_in_a_short_form_hook_counts():
    hook = f"async preHandler(request, reply) {{ {CHECK} }}"
    files = repo(route(f"{hook}, async handler{BODY}"))
    assert found(files) == []
    assert t01_admin.not_checked(files) == []


@pytest.mark.parametrize(
    "code",
    [
        f'{FASTIFY}app.route({{ method: "DELETE", url: "{URL}", ...rest }});\n',
        f"{FASTIFY}for (const options of list) app.route(options);\n",
        f'{FASTIFY}app.route({{ method: "DELETE", handler: {ARROW} }});\n',
    ],
)
def test_a_call_that_gives_no_route_is_not_followed(code):
    assert t01_admin.not_checked(repo(code)) != []


def test_a_route_with_its_calls_behind_it_is_followed():
    code = f'{FASTIFY}app\n  .route("{URL}")\n  .delete({ARROW});\n'
    files = repo(code)
    assert found(files) == ["breaksec.t01.admin-without-check"]
    assert t01_admin.not_checked(files) == []
