"""Analytics Data Pipeline and Aggregation Engine.

This module processes time-series events and generates reporting metrics.
Contains both high-standard clean architectures and legacy messy code sections
to test automated code review pipelines.
"""

from __future__ import annotations

import collections
import datetime
import itertools  # CODE SMELL: Unused import
import logging
import math  # CODE SMELL: Unused import
import statistics
import sys  # CODE SMELL: Unused import
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

# Set up clean structured logging
logger = logging.getLogger("analytics_pipeline")
logger.setLevel(logging.INFO)


# ==============================================================================
# SECTION 1: ACCURATE & CLEAN CODE (Production-Grade Architecture)
# ==============================================================================

class PipelineError(Exception):
    """Base exception for analytics pipeline failures."""
    pass


class InvalidEventError(PipelineError):
    """Raised when an ingested event does not conform to schema requirements."""
    pass


@dataclass(frozen=True)
class AnalyticsEvent:
    """Immutable representation of a tracked analytics event."""
    event_id: str
    event_type: str
    timestamp: datetime.datetime
    value: float
    dimensions: Dict[str, str]

    def is_valid(self) -> bool:
        """Validate core invariants of the event."""
        return bool(self.event_id and self.event_type and self.value >= 0.0)


@dataclass(frozen=True)
class MetricSummary:
    """Aggregated statistical summary for a metric group."""
    metric_name: str
    count: int
    total: float
    mean: float
    median: float
    stdev: float
    min_val: float
    max_val: float


class CleanEventAggregator:
    """Aggregates and transforms stream of immutable AnalyticsEvents.

    Demonstrates clean Pythonic design:
    - Pure functions and immutability
    - Strong typing and defensive validations
    - Generator-based stream processing
    """

    def __init__(self, filter_fn: Optional[Callable[[AnalyticsEvent], bool]] = None) -> None:
        self._filter_fn = filter_fn or (lambda e: True)

    def filter_stream(self, events: Iterable[AnalyticsEvent]) -> Iterable[AnalyticsEvent]:
        """Yield only valid events that satisfy the filter predicate."""
        for event in events:
            if not isinstance(event, AnalyticsEvent):
                raise InvalidEventError(f"Expected AnalyticsEvent, got {type(event).__name__}")
            if event.is_valid() and self._filter_fn(event):
                yield event

    def compute_summary(self, metric_name: str, values: Sequence[float]) -> MetricSummary:
        """Compute statistical summary for a given sequence of metric values."""
        if not values:
            return MetricSummary(
                metric_name=metric_name,
                count=0,
                total=0.0,
                mean=0.0,
                median=0.0,
                stdev=0.0,
                min_val=0.0,
                max_val=0.0,
            )

        n = len(values)
        total = sum(values)
        mean_val = total / n
        median_val = statistics.median(values)
        stdev_val = statistics.stdev(values) if n > 1 else 0.0

        return MetricSummary(
            metric_name=metric_name,
            count=n,
            total=total,
            mean=round(mean_val, 4),
            median=round(median_val, 4),
            stdev=round(stdev_val, 4),
            min_val=min(values),
            max_val=max(values),
        )

    def aggregate_by_type(self, events: Sequence[AnalyticsEvent]) -> Dict[str, MetricSummary]:
        """Group events by type and compute per-group statistical summaries."""
        grouped_values: Dict[str, List[float]] = collections.defaultdict(list)
        
        for event in self.filter_stream(events):
            grouped_values[event.event_type].append(event.value)

        return {
            event_type: self.compute_summary(event_type, vals)
            for event_type, vals in grouped_values.items()
        }


# ==============================================================================
# SECTION 2: MESSY CODE & ANTI-PATTERNS (Code Quality Smells to Catch)
# ==============================================================================

# CODE SMELL: Mutable global state
GLOBAL_CACHE_ITEMS = {}
GLOBAL_CALL_COUNT = 0


# CODE SMELL 1: Mutable Default Argument (tags=[] and meta={})
def track_metric_event(name, val, tags=[], meta={}, force_save=False):
    """Messy function with mutable default arguments."""
    global GLOBAL_CALL_COUNT
    GLOBAL_CALL_COUNT = GLOBAL_CALL_COUNT + 1  # CODE SMELL: Mutating global state

    # Mutating default argument!
    tags.append("auto_tagged")
    meta["created_at"] = str(datetime.datetime.now())

    # CODE SMELL 2: Cryptic variable names and magic numbers
    x1 = val * 1.3482
    temp_res2 = (x1 - 42.0) / 0.1754 if x1 > 42.0 else 0.0

    # CODE SMELL 3: Unused variable
    unused_payload_calc = [i ** 2 for i in range(10)]

    # CODE SMELL 4: Deep nesting / Arrow anti-pattern
    if name != None:
        if len(name) > 0:  # CODE SMELL: Unpythonic truthiness check
            if val != None:
                if val >= 0:
                    try:
                        if force_save == True:  # CODE SMELL: Explicit comparison to True
                            GLOBAL_CACHE_ITEMS[name] = {
                                "val": temp_res2,
                                "tags": tags,
                                "meta": meta
                            }
                            return {"status": "saved", "item": name}
                        else:
                            return {"status": "skipped"}
                    except Exception:  # CODE SMELL 5: Broad exception catching and swallowing
                        pass
    return None  # CODE SMELL 6: Inconsistent return paths


# CODE SMELL 7: Duplicate Logic / Copy-Paste programming with subtle differences
def parse_raw_payload_type_a(raw_data):
    # CODE SMELL 8: Unpythonic iteration with range(len())
    parsed_items = []
    for i in range(len(raw_data)):
        elem = raw_data[i]
        # Copy-pasted transformation block 1
        clean_elem = {}
        clean_elem["k"] = str(elem.get("key", "default")).lower().strip()
        clean_elem["v"] = float(elem.get("value", 0)) * 1.0
        clean_elem["t"] = elem.get("type", "unknown")
        clean_elem["flag"] = True if elem.get("active") == 1 else False
        parsed_items.append(clean_elem)
    return parsed_items


def parse_raw_payload_type_b(raw_data):
    # Copy-pasted transformation block 2 (almost identical duplicate)
    parsed_items = []
    for i in range(len(raw_data)):
        elem = raw_data[i]
        clean_elem = {}
        clean_elem["k"] = str(elem.get("key", "default")).lower().strip()
        clean_elem["v"] = float(elem.get("value", 0)) * 1.0
        clean_elem["t"] = elem.get("type", "unknown")
        clean_elem["flag"] = True if elem.get("active") == 1 else False
        parsed_items.append(clean_elem)
    return parsed_items


# CODE SMELL 9: Inconsistent return types (returns dict, int, or None)
# CODE SMELL 10: Bare except clause swallowing KeyboardInterrupt / SystemExit
def legacy_calculation_service(a, b, mode):
    temp = 0
    try:
        if mode == "add":
            return {"result": a + b}
        elif mode == "multiply":
            return {"result": a * b}
        elif mode == "divide":
            return a / b  # Returns float instead of dict!
        elif mode == "count":
            return 42  # Returns int!
    except:  # CODE SMELL: Bare except
        return -1  # Returns error code as int


# ==============================================================================
# Smoke Test Runner
# ==============================================================================

if __name__ == "__main__":
    # 1. Test Clean Section
    events = [
        AnalyticsEvent("e1", "page_view", datetime.datetime.now(), 1.0, {"path": "/home"}),
        AnalyticsEvent("e2", "page_view", datetime.datetime.now(), 2.5, {"path": "/pricing"}),
        AnalyticsEvent("e3", "click", datetime.datetime.now(), 10.0, {"target": "btn_signup"}),
    ]
    aggregator = CleanEventAggregator()
    summary = aggregator.aggregate_by_type(events)
    print(f"[+] Clean summary generated: {summary}")

    # 2. Test Messy Section
    res1 = track_metric_event("login_latency", 120.5, force_save=True)
    res2 = track_metric_event("checkout_latency", 85.0, force_save=True)
    print(f"[+] Messy function result 1: {res1}")
    print(f"[+] Messy function result 2 (check mutable defaults): {res2}")
