"""test_grade_make_prerequisites_are_followed.py: what a make target runs first is run by it, and so is a make line inside its recipe."""
import pytest

from test_grade_follow_names_what_it_cannot_follow import BASE, SETTINGS, _followed, _grade, _rows, _write


def _make(tmp_path, command, makefile):
    files = {**BASE, ".claude/settings.json": SETTINGS % command, "Makefile": makefile, "t.sh": "echo hello\n"}
    return _grade(_write(tmp_path, files))


@pytest.mark.parametrize("command,makefile", [
    ("make chk", "chk: ; bash t.sh\n"),
    ("make chk", "chk: dep\ndep:\n\tbash t.sh\n"),
    ("make chk", "chk: a\na: b\nb:\n\tbash t.sh\n"),
    ("make chk", "chk: a | dep\n\techo x\ndep:\n\tbash t.sh\na:\n\techo a\n"),
    ("make chk", "chk:\n# a note\n\tbash t.sh\n"),
    ("make chk", "chk:\nifeq (1,1)\n\tbash t.sh\nendif\n"),
    ("make lint chk", "lint:\n\techo hello\nchk:\n\tbash t.sh\n"),
    ("make chk", "lint chk:\n\tbash t.sh\n"),
    ("make chk", ".PHONY: chk\nX := 1\nchk:\n\t@$(MAKE) other\nother:\n\tbash t.sh\n"),
    ("make V=1 chk", "chk:\n\tbash t.sh\n"),
    ("make chk", "chk: a \\\n    dep\na:\n\techo a\ndep:\n\tbash t.sh\n"),
    ("make", ".DEFAULT_GOAL := dep\nchk:\n\techo x\ndep:\n\tbash t.sh\n"),
    ("make chk", "chk:\n\techo x && \\\n\tbash t.sh\n"),
])
def test_it_is_followed(tmp_path, command, makefile):
    report = _make(tmp_path, command, makefile)
    assert "t.sh" in _followed(report) and not _rows(report), (_followed(report), _rows(report))


@pytest.mark.parametrize("makefile,row", [
    ("chk: $(DEPS)\n\techo x\n", "1 name not shown (a prerequisite named by a variable)"),
    ("chk: a.o\n\techo x\n%.o: %.c\n\tbash t.sh\n", "1 name not shown (a prerequisite made by a pattern rule)"),
])
def test_a_prerequisite_that_cannot_be_told_is_listed_and_does_not_move_the_letter(tmp_path, makefile, row):
    report = _make(tmp_path, "make chk", makefile)
    assert ("Makefile", row) in _rows(report) and report["letter"] == "A", _rows(report)


def test_prerequisites_that_name_each_other_end(tmp_path):
    report = _make(tmp_path, "make chk", "chk: a\na: chk\n\tbash t.sh\n")
    assert "t.sh" in _followed(report)


def test_a_prerequisite_that_is_only_a_file_lists_nothing(tmp_path):
    report = _make(tmp_path, "make chk", "chk: t.sh\n\techo x\n")
    assert not _rows(report), _rows(report)


def test_a_makefile_is_read_once_for_all_its_targets(monkeypatch):
    """Four hundred hook commands that name four hundred targets of one Makefile read it once, not once per target: the time of a grade does not grow with their product."""
    from sunglasses import grade_follow as gf
    text = "".join(f"t{n}: p{n}\n\t@echo {n}\np{n}:\n\tbash p{n}.sh\n" for n in range(400))
    reads = []
    was = gf._MAKE_RECIPE_PREFIX

    class Counted:
        @staticmethod
        def match(line):
            reads.append(line)
            return was.match(line)

    monkeypatch.setattr(gf, "_MAKE_RECIPE_PREFIX", Counted)
    got = [gf.make_recipe(text, f"t{n}") for n in range(400)]
    assert got == [f"bash p{n}.sh\necho {n}" for n in range(400)]
    assert 0 < len(reads) <= 2 * len(text.splitlines())


def test_what_one_target_is_given_does_not_change_the_next():
    """The reading is shared between the targets, so a caller that changes its list must not change what the next one gets."""
    from sunglasses import grade_follow as gf
    text = "X := a.sh\nchk: dep\n\tbash $(X)\ndep:\n\techo d\n%.o:\n\tbash o.sh\n"
    first = gf.make_recipe_lines(text, "chk")
    kept = list(first)
    first.append((99, "changed"))
    assert gf.make_recipe_lines(text, "chk") == kept
    made = gf.make_recipe_lines(text, "z.o")
    made.clear()
    assert gf.make_recipe_lines(text, "z.o") == [(7, "bash o.sh")]
