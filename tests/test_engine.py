from mini_ids.engine import DetectionEngine
from mini_ids.events import Alert
from mini_ids.windows import SlidingCounter, SlidingDistinctCounter


class AlwaysAlert:
    def handle(self, event):
        return Alert(event, "Test", "LOW", "10.0.0.1", "", "test")


def test_repeated_alerts_are_suppressed_during_cooldown():
    seen = []
    engine = DetectionEngine([AlwaysAlert()], seen.append, cooldown=10)
    for t in [0, 1, 9, 10, 15, 20]:
        engine.process(t)
    assert [a.timestamp for a in seen] == [0, 10, 20]
    assert engine.events_seen == 6
    assert engine.alert_counts == {"Test": 3}


def test_counter_forgets_old_events_and_idle_keys():
    counter = SlidingCounter(window=10)
    assert [counter.add("a", t) for t in (100, 105, 110, 111)] == [1, 2, 3, 3]
    counter.add("b", 200)
    assert set(counter._events) == {"b"}


def test_distinct_counter_ignores_duplicates_and_expires():
    counter = SlidingDistinctCounter(window=10)
    assert counter.add("a", 80, 100) == 1
    assert counter.add("a", 22, 101) == 2
    assert counter.add("a", 80, 105) == 2  # seen again, so it stays fresh
    assert counter.add("a", 443, 112) == 2  # 22 has expired, 80 has not
    counter.add("b", 1, 200)
    assert set(counter._seen) == {"b"}
