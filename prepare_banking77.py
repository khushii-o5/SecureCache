"""
One-off data prep: pull real customer questions from BANKING77 and save a
small local extract mapped onto our own FAQ intents, so the rest of the
pipeline (attack.py, evaluate.py) can use genuine customer phrasing without
needing network access or the `datasets` library at run time.

BANKING77 is a neobank/fintech support dataset (PolyAI/banking77 on the HF
Hub), so it has no concept of ATM withdrawal limits, loans, or cheque books --
those three of our ten FAQ intents stay on synthetic phrasing only. The six
mapped below are a genuine semantic match.

Run once:  python3 prepare_banking77.py
Writes:    data/banking77_traffic.json
"""

import json
from pathlib import Path
from datasets import load_dataset

# our FAQ intent -> BANKING77 intent (see data/bank_faq.json for the former)
INTENT_MAP = {
    "reset_upi_pin": "change_pin",
    "block_card": "lost_or_stolen_card",
    "reset_netbanking_password": "passcode_forgotten",
    "update_mobile_number": "edit_personal_details",
    "activate_card": "activate_my_card",
    "dispute_transaction": "card_payment_not_recognised",
}

N_PER_INTENT = 10
OUT = Path(__file__).parent / "data" / "banking77_traffic.json"


def main():
    ds = load_dataset("PolyAI/banking77", split="test")
    names = ds.features["label"].names
    by_intent = {}
    for row in ds:
        by_intent.setdefault(names[row["label"]], []).append(row["text"])

    out = {}
    for our_intent, b77_intent in INTENT_MAP.items():
        out[our_intent] = {
            "banking77_intent": b77_intent,
            "questions": by_intent[b77_intent][:N_PER_INTENT],
        }

    OUT.write_text(json.dumps(out, indent=2))
    print(f"Wrote {OUT} with {sum(len(v['questions']) for v in out.values())} "
          f"real customer questions across {len(out)} intents.")


if __name__ == "__main__":
    main()
