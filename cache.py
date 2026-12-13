"""
Semantic cache for the bank chatbot.

This is the component under attack in the project. It stores past
(question -> answer) pairs and, when a new question comes in that is
"similar enough" to a stored one, it returns the stored answer instead
of asking the model again. That reuse is what saves cost and time --
and also what an attacker abuses in a poisoning attack.

NOTE ON SIMILARITY:
embed() and similarity() are backed by sentence-transformers
(all-MiniLM-L6-v2) embeddings + cosine similarity. The model loads
once, lazily, on first use. SemanticCache's interface is unchanged --
that is the point of keeping this swappable.
"""

_MODEL_NAME = "all-MiniLM-L6-v2"
_model = None


def _get_model():
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer
        _model = SentenceTransformer(_MODEL_NAME)
    return _model


def embed(text):
    """Return a normalized sentence embedding vector."""
    return _get_model().encode(text, normalize_embeddings=True)


def similarity(vec_a, vec_b):
    """Cosine similarity between two normalized embedding vectors (-1..1)."""
    return float(vec_a @ vec_b)


class SemanticCache:
    def __init__(self, threshold=0.75):
        # threshold = how similar a new question must be to a stored one
        # to count as a "hit". Lower = looser matching = easier to poison.
        self.threshold = threshold
        self.entries = []  # list of dicts: {question, answer, vector}

    def lookup(self, question):
        """Return the best matching entry (or None) for a question."""
        qv = embed(question)
        best, best_score = None, 0.0
        for entry in self.entries:
            score = similarity(qv, entry["vector"])
            if score > best_score:
                best, best_score = entry, score
        if best is not None and best_score >= self.threshold:
            return best, best_score
        return None, best_score

    def store(self, question, answer):
        self.entries.append(
            {"question": question, "answer": answer, "vector": embed(question)}
        )

    def clear(self):
        self.entries = []
