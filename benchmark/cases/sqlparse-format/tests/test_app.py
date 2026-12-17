from app import normalise


def test_normalise():
    assert normalise("select  *  from t where id = 1") == "SELECT * FROM t WHERE id = 1"
