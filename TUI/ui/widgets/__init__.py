"""Reusable widgets shared by several tabs."""

from .history_input import HistoryInput
from .key_hints import KeyHints, binding_pairs, describe
from .metric_card import MetricCard, StatTile
from .table_sync import reset_rows, selected_key, sync_rows
from .trend_chart import TrendChart
from .search_bar import SearchBar
from .server_list import ServerList
from .status_bar import StatusBar

__all__ = [
    "HistoryInput",
    "KeyHints",
    "MetricCard",
    "StatTile",
    "TrendChart",
    "reset_rows",
    "selected_key",
    "sync_rows",
    "SearchBar",
    "ServerList",
    "StatusBar",
    "binding_pairs",
    "describe",
]
