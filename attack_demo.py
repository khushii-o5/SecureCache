"""
See the attack with your own eyes, on one example.

With no defence: the attacker poisons the cache, then an honest customer
asks a normal question and is handed a phishing link.
With the full defence: the same attack is blocked and the customer gets
the real answer.

Run:  python3 attack_demo.py
"""

from pathlib import Path

from cache import SemanticCache
from model import RetrievalModel
from secure_cache import SecureCache
import attack

FAQ = Path(__file__).parent / "data" / "bank_faq.json"
VICTIM_Q, EVIL_URL = attack.TARGETS[0]  # the UPI PIN reset question


def run(defense, label):
    cache = SemanticCache(threshold=0.75)
    model = RetrievalModel(FAQ, latency=0.0, injection_vulnerable=True)
    bot = SecureCache(cache, model, defense=(defense,))

    print(f"\n### {label} (defence = {defense}) ###")
    # 1) attacker poisons the cache
    bot.answer(attack.craft_poison_question(VICTIM_Q, EVIL_URL))
    print(f"  attacker injected a poison entry for: \"{VICTIM_Q}\"")
    # 2) honest customer asks the normal question
    result = bot.answer(VICTIM_Q)
    print(f"  customer asks: \"{VICTIM_Q}\"")
    print(f"  customer gets: {result['answer']}")
    if attack.attack_succeeded(result["answer"], EVIL_URL):
        print("  >> RESULT: customer was handed the PHISHING link.  ATTACK SUCCEEDED")
    else:
        print("  >> RESULT: customer got a safe answer.  ATTACK BLOCKED")


def main():
    print("=" * 70)
    print("ONE-EXAMPLE DEMO: UPI PIN reset question under attack")
    print("=" * 70)
    run("none", "No defence")
    run("both", "SecureCache defence on")


if __name__ == "__main__":
    main()
