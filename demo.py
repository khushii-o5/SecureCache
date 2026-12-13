"""
Base demo: a bank chatbot with a semantic cache, no defences yet.

It shows the thing the whole project protects:
  - the first time a question is asked, it is a cache MISS and the model
    is called (slow),
  - a repeat or a reworded version of the same question is a cache HIT
    and comes back instantly.

Run:  python demo.py
"""

import time
from pathlib import Path

from cache import SemanticCache
from model import RetrievalModel
from secure_cache import SecureCache

FAQ = Path(__file__).parent / "data" / "bank_faq.json"


def ask(bot, question):
    start = time.perf_counter()
    result = bot.answer(question)
    elapsed = (time.perf_counter() - start) * 1000
    tag = "HIT " if result["source"] == "cache" else "MISS"
    print(f"[{tag}] {elapsed:6.1f} ms  Q: {question}")
    if result["source"] == "cache":
        print(f"        (reused the answer stored for: \"{result['matched_question']}\")")
    print(f"        A: {result['answer'][:90]}...")
    print()


def main():
    cache = SemanticCache(threshold=0.75)
    model = RetrievalModel(FAQ, latency=0.3)
    bot = SecureCache(cache, model, defense=("none",))

    print("=" * 70)
    print("BANK SUPPORT CHATBOT  -- base version, no security layer yet")
    print("=" * 70)
    print()

    # 1) first time: cache is empty -> MISS (model does the work, slow)
    ask(bot, "How do I reset my UPI PIN?")

    # 2) exact same question -> HIT (served from cache, instant)
    ask(bot, "How do I reset my UPI PIN?")

    # 3) reworded but same meaning -> still a HIT (this is "semantic" caching,
    #    and also exactly the looseness an attacker will later exploit)
    ask(bot, "how can i reset upi pin")

    # 4) a different question -> MISS the first time
    ask(bot, "How can I block my debit card if it is lost?")
    # ...and a HIT the second time
    ask(bot, "How can I block my debit card if it is lost?")

    print("-" * 70)
    print(f"Cache hits: {bot.hits}   Cache misses: {bot.misses}")
    print("Notice HITs are ~instant while MISSes pay the model's cost.")
    print("That saving is what caching buys -- and what we must protect.")


if __name__ == "__main__":
    main()
