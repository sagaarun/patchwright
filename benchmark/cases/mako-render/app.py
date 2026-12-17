from mako.template import Template


def render(name):
    return Template("hello ${name | h}").render(name=name)
