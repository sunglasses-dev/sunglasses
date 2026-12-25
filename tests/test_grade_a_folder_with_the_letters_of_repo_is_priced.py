"""A folder whose name holds the letters of "repo" may hold work: it is priced, also where the letters stand in `report`."""
import pytest

from sunglasses import grade_code


@pytest.mark.parametrize("name", ["repo", "repos", "myrepo", "monorepo", "my-repo", "MyRepo", "repo2", "repository", "dotfilesrepos", "repo-backup",
                                  "repoclones", "repoclone", "reporoot", "repodir", "repofiles", "reposync", "reposroot",
                                  "report", "reports", "reporting", "report-2025", "reporters"])
def test_a_folder_with_these_letters_is_priced(name):
    assert not grade_code._a_named_folder(name)
