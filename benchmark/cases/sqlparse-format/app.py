import sqlparse


def normalise(sql):
    return sqlparse.format(sql, keyword_case="upper", strip_whitespace=True)
