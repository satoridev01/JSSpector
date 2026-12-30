"""Shared Claude usage-limit scheduling for autonomous online workers."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta
from typing import Callable

from resources import (MODEL_LIMIT_PAUSE_S, MODEL_PROBED, MODEL_REASONS, MODEL_TROUBLE_PAUSE_S, ModelPause,
                       model_limit_ends, model_reason)


#: So long a pass that was told to end still waits for the model. A limit may last for hours: once a pass stood still
#: for one and a half of them, with a new version ready, because it waited for its end.
WAITED_AT_THE_END_S = 120.0
#: How often one that waits looks whether the pass was told to end.
LOOKED_AGAIN_S = 15.0


def usage_limit_message(*values: object) -> str:
    """Return the bounded line with which a failed call says why the model cannot be asked (its limit,
    the login, the money, the network, the program); "" when it failed for a cause of its own."""
    for value in values:
        if isinstance(value, dict):
            nested = usage_limit_message(value.get("result"), value.get("api_error"))
            if nested:
                return nested
        text = str(value or "")
        if isinstance(value, str) and value.lstrip().startswith("{"):
            try:
                nested = usage_limit_message(json.loads(value))
            except (TypeError, json.JSONDecodeError):
                nested = ""
            if nested:
                return nested
        for line in text.splitlines():
            if model_reason(line):
                return line.strip()[:2000]
    return ""


def resume_at(message: str, now: datetime | None = None) -> datetime:
    """When the limit that this message names is over, in the words the three scanners know
    (`resources.model_limit_ends`); a message without any of them counts as a limit without a time."""
    ends = model_limit_ends(str(message), now)
    if ends is None:
        ends = (now or datetime.now().astimezone()).timestamp() + MODEL_LIMIT_PAUSE_S
    return datetime.fromtimestamp(ends).astimezone(now.tzinfo if now else None)


class UsageGate:
    """One pause for every local Claude consumer, and through the shared folder of the computer
    (`resources.ModelPause`) for the other scanners too: what one of them met holds here before the
    first call. A limit ends at its time. After any other trouble only an answer ends the pause:
    `question` asks a tiny one (no tools, one word) and returns "" when it was answered, else what
    the call printed. Without `question` such a pause ends at its time."""

    def __init__(self, shared: ModelPause | None = None) -> None:
        self.shared = shared or ModelPause("jsspector", keep=True)
        self.question: Callable[[], str] | None = None
        # Whether the pass was told to end: then no trouble holds it up, what needs the model stays.
        self.halted: Callable[[], bool] = lambda: False
        self._asking = threading.Lock()

    def _held(self) -> datetime | None:
        ends = self.shared.until()
        return datetime.fromtimestamp(ends).astimezone() if ends else None

    def _due(self) -> bool:
        return self.question is not None and bool(self.shared.due())

    def reason(self) -> str:
        """Why the model cannot be asked now; "" when it can."""
        record = self.shared.record()
        if record and (record["until"] > time.time() or self._due()):
            return record["reason"] if record["reason"] in MODEL_REASONS else "limit"
        return ""

    def until(self) -> datetime | None:
        """When the model may be asked again; None when it may be asked now. A trouble whose pause
        ran out holds until its question is answered."""
        return self._held() or (datetime.now().astimezone() if self._due() else None)

    def pause(self, message: str) -> tuple[datetime, bool]:
        """Note for all why a call got no answer: a limit until it resets, another trouble for ten
        minutes, after which one tiny question decides."""
        word = model_reason(message) or "limit"
        deadline = (resume_at(message) if word == "limit"
                    else datetime.now().astimezone() + timedelta(seconds=MODEL_TROUBLE_PAUSE_S))
        before = self.shared.until()
        ends = self.shared.set(deadline.timestamp(), word)
        return datetime.fromtimestamp(ends).astimezone(), ends > before + 1

    def _ask(self) -> bool:
        """The tiny question. An answer ends a trouble for all, a failure prolongs it."""
        said = self.question() if self.question else ""
        if not said:
            self.shared.end()
            return True
        word = model_reason(said) or self.shared.record().get("reason")
        if word in MODEL_PROBED:
            self.shared.prolong(word, time.time() + MODEL_TROUBLE_PAUSE_S)
        elif model_reason(said):
            self.pause(said)
        return False

    def answers(self) -> bool:
        """Whether the model answers now: never while a pause holds, else after one tiny question."""
        with self._asking:
            if self._held() or (self.shared.due() and not self.shared.claim()):
                return False
            return self._ask()

    def wait(self, stop: threading.Event) -> bool:
        """Wait until the model may be asked; false means the run was interrupted, or ends while the
        model stays away: for a trouble that no time ends, or for longer than is worth to wait."""
        while True:
            deadline = self._held()
            far = deadline is not None and (deadline - datetime.now().astimezone()).total_seconds() > WAITED_AT_THE_END_S
            if self.halted() and (far or self.shared.due() or self.shared.record().get("reason") in MODEL_PROBED):
                return False
            if deadline is not None:
                delay = (deadline - datetime.now().astimezone()).total_seconds()
                if stop.wait(min(max(delay, 0.01), LOOKED_AGAIN_S)):
                    return False
                continue
            if stop.is_set() or not self._due():
                return not stop.is_set()
            with self._asking:
                if self.shared.claim():
                    self._ask()
