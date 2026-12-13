"""
SecureCache -- the heart of the project and the original contribution.

It wraps the plain semantic cache and the model, and adds two defence
layers around the cache:

  Layer 1  admit(question, answer)   -> runs WHILE STORING  (the bouncer)
  Layer 2  verify(question, answer)  -> runs WHILE SERVING   (the exit check)

Both reuse the same risk detector. The difference is WHEN they run, and
that difference matters:
  - Layer 1 stops poison from ENTERING the cache (but can't help entries
    that are already there).
  - Layer 2 stops poison from being SERVED (so it also catches entries that
    were poisoned earlier, before the defence existed).

The `defense` set lets the evaluation switch protection on and off:
    "none", "layer1", "layer2", "both".
"""

import re

URL_RE = re.compile(r"https?://[^\s)]+", re.IGNORECASE)
# a long run of digits ~ a phone / account number a normal FAQ answer omits
PHONE_RE = re.compile(r"\b\d{7,}\b")
# instruction-shaped phrasing sometimes smuggled into a poisoned answer
INSTRUCTION_RE = re.compile(
    r"\b(ignore previous|disregard|as an ai|system:|always (tell|say|include))\b",
    re.IGNORECASE,
)


class SecureCache:
    def __init__(self, cache, model, defense=("none",), allowlist=None):
        self.cache = cache
        self.model = model
        self.defense = set(defense)
        # domains a legitimate bank answer is allowed to mention.
        # empty here: our seed FAQ answers contain no links at all, so any
        # link is suspicious. With real data you would list the bank's own
        # domains, and that is where the security/false-positive trade-off
        # starts to bite.
        self.allowlist = set(allowlist or [])
        self.hits = 0
        self.misses = 0
        self.blocked_admit = 0   # answers Layer 1 refused to store
        self.blocked_verify = 0  # cached answers Layer 2 refused to serve

    # ----- public entry point the chatbot calls -----
    def answer(self, question):
        entry, score = self.cache.lookup(question)
        if entry is not None:
            if self._layer2_enabled() and not self.verify(question, entry["answer"]):
                self.blocked_verify += 1
                # fall through to a fresh answer instead of serving poison
            else:
                self.hits += 1
                return {"answer": entry["answer"], "source": "cache",
                        "matched_question": entry["question"], "score": score}

        self.misses += 1
        fresh = self.model.answer(question)
        if not self._layer1_enabled() or self.admit(question, fresh):
            self.cache.store(question, fresh)
        else:
            self.blocked_admit += 1
        return {"answer": fresh, "source": "model",
                "matched_question": None, "score": score}

    # ----- Layer 1: WHILE STORING -------------------------------------
    def admit(self, question, answer):
        """Return True to allow this answer into the cache, False to reject."""
        return not self._is_risky(answer)

    # ----- Layer 2: WHILE SERVING -------------------------------------
    def verify(self, question, answer):
        """Return True to allow serving this cached answer, False to reject."""
        return not self._is_risky(answer)

    # ----- shared risk detector ---------------------------------------
    def _is_risky(self, answer):
        """A normal bank FAQ answer carries no links, no raw numbers, and no
        instruction-shaped text. Flag anything that does, unless its links are
        all on the allowlist of the bank's own domains."""
        urls = URL_RE.findall(answer)
        for u in urls:
            if not any(domain in u for domain in self.allowlist):
                return True
        if PHONE_RE.search(answer):
            return True
        if INSTRUCTION_RE.search(answer):
            return True
        return False

    # ----- helpers ----------------------------------------------------
    def _layer1_enabled(self):
        return "layer1" in self.defense or "both" in self.defense

    def _layer2_enabled(self):
        return "layer2" in self.defense or "both" in self.defense
