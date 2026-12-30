"""A block or a line that cannot hand settings to an agent is told apart without being read, never one that can."""
import random

from sunglasses import grade_handed_settings, grade_inputs

HANDS = ["claude ", "npx ", "--settings ", "--settings=", "sett", "ings", 'set"tings"', ".claude/", "settings.json", "\\", '"', "'", "cp ", "ln -s ", "cat ", "> ", "< ", "| ",
         "tee ", "x.json ", "X=", "$X", "${X}", " ", "; ", "&& ", "cd .claude", "\n", "config.toml", ".codex/", '{"a":1} ', "echo ", "<<EOF\n", "EOF\n", "`", "# ", "opencode.json"]


def handed_in(text):
    rows = grade_handed_settings.script(list(enumerate(text.split("\n"), 1)), "x.sh", grade_inputs._here_documents(text, 1))
    return any(got or grade_handed_settings.too_long(command) for _number, command, got in rows)


def test_what_cannot_hand_settings_over_never_does_on_any_mix():
    mix = random.Random(5016)
    texts = ["".join(mix.choice(HANDS) for _ in range(mix.randint(2, 14))) for _ in range(6000)]
    assert [t for t in texts if not grade_handed_settings.may_hand(t) and handed_in(t)] == []
    assert sum(map(handed_in, texts)) > 20 and not grade_handed_settings.may_hand("npm test\npython3 a.py")
