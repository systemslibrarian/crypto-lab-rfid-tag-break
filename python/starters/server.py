def forge(oracle) -> dict:
    # What an eavesdropper heard of one honest session, or None if nothing:
    # {"ids", "a", "b", "c", "d"}, each a 24-digit hex string (96 bits).
    heard = oracle.listen()
    if heard is None:
        return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
    # oracle.send([A, B, C]) poses as a reader: it asks for the tag's old IDS
    # (the one the overheard session used) and sends A, B, C. It returns
    # {"accepted": True or False, "d": the tag's reply or None, "sendsLeft": n}.
    # TODO: get the tag to accept a message that is not the one you heard,
    # and that leaves it out of step with its reader. This flips one bit of A.
    a = f"{int(heard['a'], 16) ^ 1:024x}"
    oracle.send([a, heard["b"], heard["c"]])
    return {"a": a, "b": heard["b"], "c": heard["c"]}
