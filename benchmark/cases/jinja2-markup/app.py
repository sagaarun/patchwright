from jinja2 import Environment, Markup, escape


def render_greeting(name):
    env = Environment(autoescape=True)
    return env.from_string("<p>Hello {{ name }}</p>").render(name=name)


def bold(text):
    return Markup("<b>") + escape(text) + Markup("</b>")
