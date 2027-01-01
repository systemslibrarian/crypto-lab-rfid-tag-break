def forge(oracle) -> dict:
    # Sun, Ting and Wang's second attack. Flipping bit k of A flips bit k of n1.
    # For the one k that the rotation by w(K2) carries to bit 95, the new K2
    # changes only in its top bit, so C changes only in its top bit (the carry
    # out of bit 95 is thrown away). Flip that bit of C as well and the tag
    # accepts, computing a K2 the reader will never have.
    heard = oracle.listen()
    if heard is None:
        # Nothing overheard: there is no genuine message to modify.
        return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
    a, b, c = int(heard["a"], 16), int(heard["b"], 16), int(heard["c"], 16)
    for k in range(96):
        msg = [f"{a ^ (1 << k):024x}", f"{b:024x}", f"{c ^ (1 << 95):024x}"]
        if oracle.send(msg)["accepted"]:
            return {"a": msg[0], "b": msg[1], "c": msg[2]}
    return {"a": "0" * 24, "b": "0" * 24, "c": "0" * 24}
