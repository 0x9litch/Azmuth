"""
Incremental DataTable updates (used by Services, Processes, Incidents, Activity).

The old way, `table.clear()` + `add_row()` for every row, rebuilt the whole
table on every refresh and on every letter typed in a search: hundreds of
rows created, measured and laid out again each time.

sync_rows() compares the wanted rows with what the table already shows:
  - rows that disappeared are removed,
  - new rows are added,
  - only cells whose value changed are updated,
  - if just the ORDER changed (e.g. processes sorted by CPU), the table is
    re-sorted in place instead of rebuilt,
and the cursor stays on the same row KEY (not the same position).

Always use reset_rows() instead of table.clear() on a table managed here,
so the cache of what is displayed stays correct.
"""

_CACHE = "_azmuth_rows"  # key -> list of the cell objects currently in the table


def _same(a, b):
    """rich Text == ignores the base style (Text("x", style="red") == Text("x")),
    so a row that only changes colour (e.g. an incident turning resolved/dim)
    would not be repainted. Compare text, base style and spans."""
    if hasattr(a, "plain") and hasattr(b, "plain"):
        return a.plain == b.plain and str(a.style) == str(b.style) and a.spans == b.spans
    return a == b


def _cache(table):
    cache = getattr(table, _CACHE, None)
    if cache is None:
        cache = {}
        setattr(table, _CACHE, cache)
    return cache


def selected_key(table):
    if not table.row_count:
        return None
    try:
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
    except Exception:
        return None


def reset_rows(table):
    """Empty the table (keeps the columns) and forget the cache."""
    table.clear()
    _cache(table).clear()


def sync_rows(table, rows):
    """
    Make the table show *rows* — a list of (key, [cells]) in display order —
    touching only what changed. Keys must be unique strings.
    """
    cache = _cache(table)
    keep = selected_key(table)
    wanted = dict(rows)
    columns = list(table.columns)

    # remove_row() re-indexes the whole table each call, so removing most
    # rows one by one (e.g. a search hiding 300 of 400) costs more than a
    # rebuild; measured: 390 removals ~60 ms vs rebuild ~13 ms.
    gone = sum(1 for k in cache if k not in wanted)
    if gone > 50 and gone > len(cache) // 2:
        reset_rows(table)
        for key, cells in rows:
            table.add_row(*cells, key=key)
            cache[key] = list(cells)
        _restore_cursor(table, keep, cache)
        return

    # 1. rows that are gone
    for key in [k for k in cache if k not in wanted]:
        table.remove_row(key)
        del cache[key]

    # 2. changed cells / new rows
    for key, cells in rows:
        shown = cache.get(key)
        if shown is None:
            table.add_row(*cells, key=key)
            cache[key] = list(cells)
            continue
        for i, cell in enumerate(cells):
            if not _same(shown[i], cell):
                table.update_cell(key, columns[i], cell)
                shown[i] = cell

    # 3. order: sort in place when it differs
    order = [key for key, _ in rows]
    if [row.key.value for row in table.ordered_rows] != order:
        # DataTable.sort only passes cell values to the key function, so map
        # the identity of each row's first cell object to its wanted position.
        position = {id(cache[key][0]): i for i, key in enumerate(order)}
        table.sort(columns[0], key=lambda first_cell: position.get(id(first_cell), 0))

    # 4. cursor back on the same row
    _restore_cursor(table, keep, cache)


def _restore_cursor(table, keep, cache):
    if keep in cache:
        try:
            index = table.get_row_index(keep)
            if index != table.cursor_row:
                table.move_cursor(row=index, animate=False)
        except Exception:
            pass
