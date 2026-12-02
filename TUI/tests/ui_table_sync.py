"""sync_rows: incremental table updates must end up identical to a full rebuild."""
import asyncio, os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
from rich.text import Text
from textual.app import App
from textual.widgets import DataTable
from TUI.ui.widgets.table_sync import reset_rows, sync_rows

ok = 0
def check(name, cond, info=""):
    global ok
    assert cond, f"{name}: {info}"
    ok += 1
    print("✓", name)

def rows(spec):  # spec: list of (key, value, style)
    return [(k, [Text(k), Text(v, style=st)]) for k, v, st in spec]

def shown(t):
    return [(r.key.value, t.get_row(r.key)[1].plain, str(t.get_row(r.key)[1].style)) for r in t.ordered_rows]

class A(App):
    def compose(self):
        yield DataTable(id="t")

async def main():
    app = A()
    async with app.run_test() as pilot:
        t = app.query_one(DataTable)
        t.add_column("k", key="k"); t.add_column("v", key="v")
        sync_rows(t, rows([("a", "1", ""), ("b", "2", ""), ("c", "3", "")]))
        check("initial fill", shown(t) == [("a", "1", ""), ("b", "2", ""), ("c", "3", "")], shown(t))

        t.move_cursor(row=1)  # on "b"
        sync_rows(t, rows([("c", "3", ""), ("b", "9", ""), ("d", "4", "")]))  # a gone, d new, b changed, reordered
        check("remove + add + update + reorder", [k for k, _, _ in shown(t)] == ["c", "b", "d"] and shown(t)[1][1] == "9", shown(t))
        check("cursor stays on the same row key", t.coordinate_to_cell_key(t.cursor_coordinate).row_key.value == "b")

        sync_rows(t, rows([("c", "3", ""), ("b", "9", "red"), ("d", "4", "")]))
        check("colour-only change is applied", shown(t)[1][2] == "red", shown(t))

        before = t.get_row("c")[0]
        sync_rows(t, rows([("c", "3", ""), ("b", "9", "red"), ("d", "4", "")]))
        check("unchanged rows are not replaced", t.get_row("c")[0] is before)

        sync_rows(t, [])
        check("empty", t.row_count == 0)
        sync_rows(t, rows([("x", "1", "")])); reset_rows(t); sync_rows(t, rows([("x", "1", "")]))
        check("reset_rows then sync rebuilds cleanly", shown(t) == [("x", "1", "")], shown(t))
    print(f"\n{ok} table sync checks passed")

asyncio.run(main())
