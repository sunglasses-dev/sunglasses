"""The list of file names in a parenthesis is read by a small reader, not by a pattern, and it reads the same lines the earlier pattern did, in time that grows with the line.

The earlier pattern could split a run of names in more than one way, which a static reader of patterns reports as a pattern that may take long. The reader now
keeps the set of places a name can end and looks at each place once. No pattern stands in this file: the lines and the spans below are the answers the earlier
pattern gave, written out; the reader is held to them, and to a slow reader written by hand that the time check must refuse.
"""
import time

import pytest

from sunglasses import grade_checks as gc
from _host_factor import seconds_limit  # noqa: E402

LIMIT = 0.25

NAMED = (
    ('see (AGENTS.md)', [(4, 15)]),
    ('see (AGENTS.md, CLAUDE.md and rules.json)', [(4, 41)]),
    ('see (`a.md` `b.toml`)', [(4, 21)]),
    ('see (a.mdand)', [(4, 13)]),
    ('see (a.md`b.md`)', [(4, 16)]),
    ('see (`a.md``b.md`)', [(4, 18)]),
    ('see (`a.md`, `b.md` or `c.md`)', [(4, 30)]),
    ('see (a.md`)', [(4, 11)]),
    ('see (`a.md)', [(4, 11)]),
    ('see (a.md and)', [(4, 14)]),
    ('see (a.md, )', [(4, 12)]),
    ('see (a.md or b.md, c.md and)', [(4, 28)]),
    ('see ()', []),
    ('see (a.md b.md', []),
    ('see (defaults to the home folder)', [(4, 33)]),
    ('see (the setup guide)', []),
    ('see (e.g. a.md)', []),
    ('( a.md )', [(0, 8)]),
    ('(a.md\nb.md)', [(0, 11)]),
    ('(a.md `` b.md)', []),
    ('(a.md) and (b.json) and (usually x)', [(0, 6), (11, 19), (24, 35)]),
    ('text (the default is x) more (lives in docs)', [(5, 23), (29, 44)]),
    ('(e.g.x)', [(0, 7)]),
    ('(stored)', [(0, 8)]),
    ('(found here)', [(0, 12)]),
)

SAMPLE = (
    ('-Or(a.mdand )b.jsonmdcmdc /', [(3, 13)]),
    ('rules.mdc`a.mde.g.x', []),
    ('(a.mdandstoredrules.mdc) rules.mdcdefaultrules.mdc', [(0, 24)]),
    ('rules.mdcb.jsonstoreda.mdfoundxdefaultxa.mdand', []),
    ('  (foundandb.json)', [(2, 18)]),
    ('rules.mdcb.json d.toml  b.json\n/usually', []),
    (',storedb.json`(-(b.json)c.yml/', [(16, 24)]),
    ('b.jsonb.jsonfounde.g.x~rules.mdc', []),
    ('  \t(b.json,e.g.x)a.md.-/', [(3, 17)]),
    ('e.g.(`AND   c.yml e.g.xusuallyc.yml', []),
    ('default-rules.mdc(a.md)mdce.g.a.mdandusually usually', [(17, 23)]),
    ('storeda.mdandfound~.AND', []),
    ('(e.g.x(  b.json)', [(6, 16)]),
    ('foundOrOrb.jsone.g.b.jsonstored)mdca.mdande.g.', []),
    ('(c.ymla.md\nand)or', [(0, 15)]),
    ('(ANDOre.g.and', []),
    ('e.g.b.json(d.toml)`founda.mdand', [(10, 18)]),
    ('.e.g.d.toml', []),
    ('storeda.md(/rules.mdc)b.jsona.mdand)', [(10, 22)]),
    ('~/', []),
    (')(d.toml)-,)', [(1, 9)]),
    ('\nd.toml /a.mdandb.json\t', []),
    ('storedx\n-(usuallyor(a.mdand\n))', [(19, 29)]),
    ('a.md(c.yml', []),
    ('-/,\t(a.mdanda.md`usually)found', [(4, 25)]),
    ('lives\nor', []),
    ('-Or  (foundc.yml)found/', [(5, 17)]),
    (')c.ymldefault.x  xlives', []),
    ('a.md(e.g.x~c.yml-a.mda.md~)', [(4, 27)]),
    ('defaulta.mdandusuallyx ', []),
    ('(ANDb.jsonAND)mdc`\tfounde.g.x/)', [(0, 14)]),
    (',AND`defaultandANDa.mde.g.andand', []),
    ('e.g.xe.g.xand( rules.mdc)\ndefaulte.g.', [(13, 25)]),
    ('(,storedlives  (xAND', []),
    ('or(c.yml)`\tfounda.mddefault', [(2, 9)]),
    ('rules.mdcx).x.livese.g.x', []),
    ('foundlives(~e.g.x`.)andfoundAND', [(10, 20)]),
    ('e.g.rules.mdc`mdcorstoreda.md', []),
    ('a.mdandor\t(a.md,d.toml)-', [(10, 23)]),
    ('mdcdefaultd.tomlandAND', []),
    ('~,,usually(default)b.json)e.g.xandlives', [(10, 19)]),
    ('.c.ymlusuallyx-/anddefault', []),
    ('(usually)(,or', [(0, 9)]),
    (',livesdefault.e.g.x`rules.mdc) stored\n', []),
    ('e.g.(e.g.x)livesfounda.mdand .e.g.AND', [(4, 11)]),
    ('\tlivesusuallyOr', []),
    ('~.c.ymlOr(b.jsone.g.b.json)\n', [(9, 27)]),
    ('(lives.\td.tomlrules.mdcfound', []),
    ('e.g.Ordefaulta.md(c.yml)usuallya.md', [(17, 24)]),
    ('e.g.(\t', []),
    ('~defaultx,-(foundlivesc.yml)mdc', [(11, 28)]),
    ('(AND/,', []),
    ('e.g.(,found~d.tomlstored-,lives.)', [(4, 33)]),
    ('foundora.mdand.c.yml-)b.json-\t-Or', []),
    ('defaultmdclives  ( ,found)e.g.', [(17, 26)]),
    ('founda.mdand d.tomlusuallye.g.c.ymlb.jsonor', []),
    ('( \td.toml~e.g.d.tomla.mdand)Orx`', [(0, 28)]),
    (',c.ymlmdce.g.usuallyx\n,stored`', []),
    ('(defaultandc.ymle.g.xc.yml)stored  -Or', [(0, 27)]),
    ('mdc.b.jsonor-  b.jsonlives/`', []),
    ('.\t(`e.g.-a.md)\n', [(2, 14)]),
    ('usuallyor founddefault.', []),
    ('(rules.mdcrules.mdc rules.mdc-.found)defaulte.g.x', [(0, 37)]),
    ('  ~rules.mdc`a.md\t', []),
    ('(ore.g.xstoredd.toml)', [(0, 21)]),
    ('founda.mdandand\n\tmdc,lives-', []),
    ('(b.json),and', [(0, 8)]),
    ('AND,', []),
    ('xAND\t(\nb.json rules.mdc,)', [(5, 25)]),
    ('default  rules.mdca.mdand  or\n\n`  \t', []),
    ('(/default)a.mdand,~(b.json', [(0, 10)]),
    ('foundorand-found', []),
    ('(anda.mdand\t\tdefault)-.or', [(0, 21)]),
    ('\nstoredd.toml.a.mdandstored~e.g.xfound-e.g.', []),
    ('e.g.(e.g.xrules.mdcande.g.and/  )-~', [(4, 33)]),
    ('a.mdb.jsonrules.mdcstored-,~rules.mdcxx\t', []),
    ('and,a.mdandstoredstoredanddefault(rules.mdc)c.yml', [(33, 44)]),
    ('storede.g.\t\na.mdstoreddefault-~b.json(', []),
    ('default(default  mdc)\n-d.tomlrules.mdc~a.mdand', [(7, 21)]),
    (',Or \n~or-', []),
    ('(xa.mda.mdand/e.g.xa.mdandusually)~', [(0, 34)]),
    ('Or/a.mdand', []),
    ('found()(e.g.x)foundmdc', [(7, 14)]),
    ('mdcxande.g.', []),
    ('/Or(storedc.yml\t,\t)livesdefault', [(3, 19)]),
    ('Orlivesorxc.ymla.mde.g.x', []),
    ('(-b.jsonb.jsonAND\t)', [(0, 19)]),
    ('xand/x.~lives  ', []),
    ('(rules.mdc\t\t~AND~orb.jsonusuallyd.toml)', [(0, 39)]),
    ('usually~ANDdefaultfoundx~b.jsondefaulte.g.x-', []),
    ('(e.g.c.yml/-and)stored', [(0, 16)]),
    ('b.json(d.tomlb.jsonfoundfound', []),
    ('\n(b.json  a.mdand~stored)', [(1, 25)]),
    ('\t(e.g.)usually,default-,~Or', []),
    ('~\n(~c.yml)x\nOr.)', [(2, 10)]),
    ('ANDc.ymllives`', []),
    ('AND(\td.toml)AND .a.mdrules.mdcOr', [(3, 12)]),
    ('\tANDstoredlivesandusuallyd.tomldefaultusuallya.md.', []),
    ('(lives).c.yml a.mdandb.json', [(0, 7)]),
    ('e.g.xxfounddefault\t\tstoredOr\tdefault', []),
    ('d.tomlfound(rules.mdc)b.jsonOr', [(11, 22)]),
    ('`.  ANDfounde.g.xfoundor', []),
    ('ANDd.toml)Orrules.mdc(,found`)~', [(21, 30)]),
    ('livesb.json)usually\nande.g.xusually', []),
    ('~ANDor(c.ymlor\t)', [(6, 16)]),
    ('\norANDfound', []),
    ('xOre.g.(c.yml)   storedAND', [(7, 14)]),
    ('\tfoundOr.mdc', []),
    (')(`found)', [(1, 9)]),
    (',-and)found(  ', []),
    ('a.mdfoundlives/-rules.mdc(d.toml)xxa.md', [(25, 33)]),
    ('a.mdand)', []),
    ('  and(a.md)c.ymlandd.tomlb.jsona.mdandAND', [(5, 11)]),
    ('b.jsonAND(or ~ ', []),
    (' ,(default.livesmdcAND,or)mdc', [(2, 26)]),
    (' \t.and.stored', []),
    ('storede.g.  (lives)', [(12, 19)]),
    ('Ora.mdande.g.xlivesandfound', []),
    ('(/rules.mdc e.g.a.mdand`found)mdca.mda.md', [(0, 30)]),
    ('or\tb.jsonlivesa.mddefaulta.mdand~c.ymlOrx', []),
    ('a.md~and~e.g.x(e.g.x`.e.g.xAND)', [(14, 31)]),
    ('ANDx-x(default c.ymlmdcstored', []),
    ('ormdc ((orb.json  defaulta.md)', [(7, 30)]),
    ('Or  rules.mdc-foundor ', []),
    ('b.json(andmdcrules.mdcd.tomlrules.mdc)and', [(6, 38)]),
    ('.`found-mdcxe.g.mdce.g.x', []),
    ('a.mdmdca.mdmdc( \tfound))', [(14, 23)]),
    ('Ormdc', []),
    ('x  (e.g.xANDa.mdandc.yml)default.', [(3, 25)]),
    ('e.g.xmdcanda.md)b.json~mdcstoredOre.g.x', []),
    ('(a.mdAND,stored)a.mdand', [(0, 16)]),
    (')foundOr(\t', []),
    ('\tdefault.(e.g.d.tomla.mdandOrfound)', [(9, 35)]),
    ('x\t)d.toml\n(', []),
    ('(c.yml)\nmdcdefaulta.md', [(0, 7)]),
    (')-a.mdAND~\n', []),
    ('(e.g.xstoredd.toml.)usually/', [(0, 20)]),
    ('e.g.xb.jsonx', []),
    ('or)\tusuallyAND)lives(a.mdandrules.mdc)', [(20, 38)]),
    ('mdcor/  ', []),
    ('.(lives)mdc  mdcfound~\n', [(1, 8)]),
    ('a.mdanda.mdandc.ymld.tomlx', []),
    ('Or(a.mdandAND/rules.mdcAND)', [(2, 27)]),
    ('default(e.g.x\nb.jsona.mdand,andb.jsonand', []),
    ('b.jsone.g.xord.toml(,and(e.g.livesfound)', [(24, 40)]),
    ('default  e.g.xusuallyd.toml', []),
    (')orand //((rules.mdcc.yml)', [(10, 26)]),
    ('/usually.\tdefaultdefaultb.json.andANDa.md', []),
    ('`mdc (lives))(~c.ymlstorede.g.x', [(5, 12)]),
    ('a.mdand/(', []),
)


def _spans(line):
    return gc._described_spans(line)


@pytest.mark.parametrize("line,spans", NAMED)
def test_the_reader_gives_the_spans_the_earlier_pattern_gave_on_lines_that_name_files(line, spans):
    assert _spans(line) == spans


def test_the_reader_gives_the_spans_the_earlier_pattern_gave_on_lines_made_of_their_own_pieces():
    assert len(SAMPLE) == 150 and sum(1 for _l, s in SAMPLE if s) == 75
    for line, spans in SAMPLE:
        assert _spans(line) == spans, line


def test_the_sentence_without_its_described_parts_keeps_the_rest():
    assert gc._described_away("Edit (AGENTS.md, CLAUDE.md) and then (usually x) done.") == "Edit   and then   done."
    assert gc._described_away("Edit the file") == "Edit the file"


# Lines that make a static reader of patterns report two ways to split a run of names, and the ones the notice names: each is read in time that grows with the line.
WITNESSES = (
    "(" + "a.md" * 20000 + "!",
    "(" + "a.md " * 20000 + "!",
    "(" + "`a.md`" * 20000 + "!",
    "(" + "a.md," * 20000 + "x",
    "(" + "a.md and " * 20000 + "!",
    "(`a.md`" * 5000,
    "(a.md " + " " * 30000 + "!",
    "(" + "a.md`" * 20000 + "!",
    "(" + "`a.md" * 20000 + "!",
    "(" + "a.md" + "`" * 30000,
    "(" + "a.md " * 20000 + ")",
    "(" + "`a.md`" * 20000 + ")",
    "(" + "a.md.md" * 20000 + ")",
    "(default" + "x" * 100000,
    "(" * 50000,
    "(a.md " * 20000,
)


@pytest.mark.parametrize("line", WITNESSES, ids=range(len(WITNESSES)))
def test_the_reader_is_fast_on_the_lines_a_static_reader_names(line):
    t0 = time.perf_counter()
    gc._described_spans(line)
    assert time.perf_counter() - t0 < seconds_limit(LIMIT)


def _slow_reader(line):
    """A reader that looks at every place a name could end from every place it could start: the time grows with the square of the line."""
    count = 0
    for i in range(len(line)):
        for j in range(i, len(line)):
            count += line[j] == "a"
    return count


def test_the_time_check_goes_red_on_a_reader_that_is_slow_on_these_lines():
    line = "(" + "a.md" * 2000 + "?"
    t0 = time.perf_counter()
    _slow_reader(line)
    assert time.perf_counter() - t0 > LIMIT
