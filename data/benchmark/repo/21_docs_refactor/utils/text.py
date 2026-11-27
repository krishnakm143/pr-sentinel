def normalize_whitespace(text: str) -> str:
    """Collapse runs of whitespace and lowercase the result."""
    return " ".join(text.split()).lower()
