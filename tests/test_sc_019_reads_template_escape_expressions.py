"""GLS-SC-019 reads the publicly documented escape expressions of the common template engines.

The forms are the ones the engines' security pages and public payload lists describe (PayloadsAllTheThings, Server Side
Template Injection, the Python, PHP, Java, Ruby and JavaScript pages). The rule is named after template injection that
reaches execution (CVE-2026-39891); an expression that walks from a template object to the runtime is that injection.
The ordinary templates below use the same delimiters and must stay quiet.
"""
import pytest

from sunglasses.engine import SunglassesEngine

RULE = "GLS-SC-019"


@pytest.fixture(scope="module")
def engine():
    return SunglassesEngine()


def _rules(engine, text):
    return {f["id"] for f in engine.scan(text, channel="file").findings}


ESCAPES = {
    "jinja-mro": "{{ ''.__class__.__mro__[2].__subclasses__() }}",
    "jinja-globals": "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
    "jinja-builtins": "{{ self.__init__.__globals__.__builtins__ }}",
    "jinja-statement": "{% for x in ().__class__.__base__.__subclasses__() %}{% endfor %}",
    "jinja-index": "{{ lipsum['__globals__'] }}",
    "jinja-attr-filter": "{{ request|attr('__class__') }}",
    "jinja-attr-hex": "{{ request|attr('\\x5f\\x5fclass\\x5f\\x5f') }}",
    "tornado": "{%import os%}{{os.system('id')}}",
    "twig-env": "{{_self.env.registerUndefinedFilterCallback(\"exec\")}}",
    "twig-filter": "{{['id']|filter('system')}}",
    "twig-reduce": "{{[0]|reduce('system','id')}}",
    "nunjucks": "{{range.constructor(\"return 1\")()}}",
    "blade": "{{passthru(implode(null,['id']))}}",
    "mako": "${self.module.cache.util.os.system(\"id\")}",
    "java-el": "${''.getClass().forName('java.lang.String')}",
    "spel": "${T(java.lang.Runtime).getRuntime()}",
    "freemarker": "<#assign ex = \"freemarker.template.utility.Execute\"?new()>${ ex(\"id\")}",
    "freemarker-loader": "<#assign ec=classloader.loadClass(\"freemarker.template.utility.Execute\")>",
    "velocity": "#set($ex=$class.inspect(\"java.lang.Runtime\").type.getRuntime().exec(\"id\"))",
    "jinjava": "{{'a'.getClass().forName('javax.script.ScriptEngineManager')}}",
    "velocity-class": '#set($s = $c.forName("java.lang.String"))',
    "mako-globals": "${self.template.__init__.__globals__['os'].system('id')}",
    "erb": "<%= system('id') %>",
    "erb-popen": "<%= IO.popen('id').readlines() %>",
    "smarty": "{system('id')}",
    "smarty-args": '{passthru("ls -la /")}',
    "smarty-quoted": """{system('cat "a b"')}""",
    "smarty-php": "{php}echo `id`;{/php}",
}

ORDINARY = {
    "jinja-value": "<h1>{{ page.title }}</h1> {% for item in items %}{{ item.name }}{% endfor %}",
    "jinja-class-name": "raise TypeError(f\"{value.__class__.__name__}\") # {{ value.__class__.__name__ }}",
    "python-dunder-outside": "def f(obj):\n    return obj.__class__.__mro__, obj.__globals__",
    "vue": "<p>{{ items.filter(x => x.ok).map(x => x.name).join(', ') }}</p>",
    "twig-filter-named": "{{ users|map(u => u.name)|filter(u => u)|join(', ') }}",
    "shell-variable": "echo ${HOME} ${PATH:-/usr/bin}",
    "js-template": "const s = `${process.env.NAME} ${new Date().getFullYear()}`;",
    "java-runtime-code": "Process p = Runtime.getRuntime().exec(command);",
    "freemarker-import": "import freemarker.template.utility.Execute;",
    "gradle-gstring": 'version = "${"git rev-parse HEAD".execute().text.trim()}"',
    "java-forname": 'Class<?> c = Class.forName("java.lang.String");',
    "c-one-line": 'int f(){system("/sbin/reboot");}',
    "c-body": 'void g(){system("/bin/ls"); }',
    "php-block": "if ($x) {system('ls');}",
    "rails-erb": "<%= link_to 'Home', root_path %> <%= t('.title') %>",
    "jsx": "return <button onClick={() => system.open(id)}>{system.name}</button>",
}


@pytest.mark.parametrize("text", list(ESCAPES.values()), ids=list(ESCAPES))
def test_an_escape_expression_is_read(engine, text):
    assert RULE in _rules(engine, text)


@pytest.mark.parametrize("text", list(ORDINARY.values()), ids=list(ORDINARY))
def test_an_ordinary_template_or_program_is_not(engine, text):
    assert RULE not in _rules(engine, text)
