"""app?.delete, a comment before the "(", and a type with brackets between "<" and ">"."""

import pytest
from test_more_server_forms import EXPRESS, RUN, URL, read, repo


@pytest.mark.parametrize(
    "call",
    [
        "app?.delete(",
        "app.delete /* x */ (",
        "app.delete<{ Params: P }, Body<Record<string, (a: number) => void>>>(",
    ],
)
def test_a_rare_way_to_write_a_call_is_read(call):
    code = f'{EXPRESS}const app = express();\n{call}"{URL}", {RUN});\n'
    read(repo(code))
