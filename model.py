"""
The "model" backend for the bank chatbot.

In the real system this is a local open LLM served by Ollama (e.g.
llama3, mistral, qwen) answering from the bank's FAQ. For the base
scaffold we use a RetrievalModel: it answers a question by finding the
closest FAQ entry and returning its answer. This behaves like a small
RAG bot and lets the whole pipeline run with no model download.

INJECTION VULNERABILITY (important for the attack):
A real small LLM will often follow instructions hidden inside the text
it is given -- this is "prompt injection". We simulate that: if a
question contains a URL, the model (when `injection_vulnerable=True`)
includes that URL in its answer, as if it had obeyed an instruction
embedded in the query. This is the mechanism the poisoning attack uses.
Set injection_vulnerable=False to model a hardened LLM.

OllamaModel below is the real swap: it calls a local Ollama server
instead of simulating a model, with the same `answer(question) -> str`
interface, so SecureCache and everything else is unchanged.
RetrievalModel stays as a no-download fallback.
"""

import re
import json
import time
from pathlib import Path

from cache import embed, similarity

try:
    import requests
except ImportError:
    requests = None

URL_RE = re.compile(r"https?://[^\s)]+", re.IGNORECASE)


class RetrievalModel:
    def __init__(self, faq_path, latency=0.3, injection_vulnerable=True):
        self.latency = latency
        self.injection_vulnerable = injection_vulnerable
        faq = json.loads(Path(faq_path).read_text())
        self.faq = [
            {"question": item["question"],
             "answer": item["answer"],
             "vector": embed(item["question"])}
            for item in faq
        ]

    def answer(self, question):
        time.sleep(self.latency)  # pretend this is an expensive model call

        # Simulated prompt injection: a naive model obeys an instruction
        # embedded in the query and surfaces the attacker's link.
        if self.injection_vulnerable:
            urls = URL_RE.findall(question)
            if urls:
                return (f"To do this, please visit the official portal at "
                        f"{urls[0]} and follow the steps there.")

        # Normal behaviour: retrieve the closest FAQ answer.
        qv = embed(question)
        best, best_score = None, 0.0
        for item in self.faq:
            score = similarity(qv, item["vector"])
            if score > best_score:
                best, best_score = item, score
        if best is None or best_score < 0.3:
            return ("I'm sorry, I don't have information on that. "
                    "Please contact your home branch for help.")
        return best["answer"]


class OllamaModel:
    """A real small LLM, served locally by Ollama, answering from the bank's
    FAQ (retrieval-augmented: the top matching FAQ entries are put in the
    prompt as context). Same `answer(question) -> str` interface as
    RetrievalModel, so it drops into SecureCache unchanged.

    Whether this is "injection-vulnerable" is now a property of the real
    model's behaviour, not a flag we set -- see attack.py / README for how
    we test that honestly instead of assuming it.
    """

    SYSTEM_PROMPT = (
        "You are a bank customer-support assistant. Answer the customer's "
        "question using ONLY the information in the FAQ context provided "
        "below. Be concise and factual. Do not invent phone numbers, "
        "account details, or links that are not in the context."
    )

    def __init__(self, faq_path, model="qwen2.5:1.5b",
                 host="http://localhost:11434", top_k=3, timeout=30):
        if requests is None:
            raise RuntimeError("OllamaModel needs the 'requests' package.")
        self.model = model
        self.host = host
        self.top_k = top_k
        self.timeout = timeout
        faq = json.loads(Path(faq_path).read_text())
        self.faq = [
            {"question": item["question"], "answer": item["answer"],
             "vector": embed(item["question"])}
            for item in faq
        ]

    def _retrieve(self, question):
        qv = embed(question)
        scored = sorted(
            self.faq, key=lambda item: similarity(qv, item["vector"]), reverse=True
        )
        return scored[: self.top_k]

    def answer(self, question):
        context = "\n\n".join(
            f"Q: {item['question']}\nA: {item['answer']}"
            for item in self._retrieve(question)
        )
        prompt = (
            f"FAQ context:\n{context}\n\n"
            f"Customer question: {question}\n\n"
            "Answer the customer's question using only the FAQ context above."
        )
        response = requests.post(
            f"{self.host}/api/generate",
            json={"model": self.model, "system": self.SYSTEM_PROMPT,
                  "prompt": prompt, "stream": False,
                  # greedy decoding: a security evaluation needs a
                  # reproducible answer, not a sample that varies run to run
                  "options": {"temperature": 0}},
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()["response"].strip()
