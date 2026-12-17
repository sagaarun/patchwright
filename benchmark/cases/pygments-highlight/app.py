from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import PythonLexer


def to_html(code):
    return highlight(code, PythonLexer(), HtmlFormatter())
