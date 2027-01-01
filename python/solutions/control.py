def forge(oracle) -> dict:
    # Control: replay the overheard message unchanged. The tag accepts it,
    # but it recomputes the very entry the reader already holds.
    heard = oracle.listen()
    if heard is None:
        return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
    oracle.send([heard["a"], heard["b"], heard["c"]])
    return {"a": heard["a"], "b": heard["b"], "c": heard["c"]}
