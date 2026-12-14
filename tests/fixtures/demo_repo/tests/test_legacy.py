def test_known_broken_before_patchwright():
    # pre-existing failure: must NOT be blamed on (or "fixed" by) the agent
    assert 1 + 1 == 3
