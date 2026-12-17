def test_known_bug_tracked_in_issue_42():
    assert round(2.675, 2) == 2.68  # float rounding bug the team already knows about
