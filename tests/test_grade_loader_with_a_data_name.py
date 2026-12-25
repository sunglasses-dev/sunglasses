"""A language's own loader runs the file it is handed, whatever its name says. The forms it is written in are followed; what node reads as data, and a
library's name, are not."""
import pytest

from sunglasses import grade_follow as F

RUN = [("tools/go.py", "import runpy\nrunpy.run_path('data/blob.dat')\n", "py"),
       ("tools/go.py", "runpy.run_path(os.path.join(os.path.dirname(__file__), 'blob.dat'))\n", "py"),
       ("tools/go.py", "SourceFileLoader('m', 'data/rows.csv').load_module()\n", "py"),
       ("tools/go.py", "imp.load_source('m', HERE + '/rows.log')\n", "py"),
       ("tools/go.js", "require('../data/rows.csv')\n", "js"),
       ("tools/go.js", "require(path.join(__dirname, 'blob.dat'))\n", "js"),
       ("tools/go.mjs", "const x = require(\"./a.woff2\");\n", "js")]

NOT_A_SCRIPT = [("tools/go.js", "require('../data/rows.json')\n"),
                ("tools/go.js", "require('datatables.net')\n"),
                ("tools/go.js", "require('socket.io-client')\n"),
                ("tools/go.js", "require.resolve('./rows.csv')\n"),
                ("tools/go.js", "fs.readFileSync('./rows.csv')\n"),
                ("tools/go.py", "runpy.run_path(sys.argv[1]); open('rows.csv')\n"),
                ("tools/go.py", "open('data/blob.dat').read()\n"),
                ("tools/go.py", "runpy.run_path('tools/other.py')\n")]


@pytest.mark.parametrize("path, text, language", RUN)
def test_a_loader_is_followed_with_a_data_name(path, text, language):
    assert [x.language for x in F.code_names(path, text) if isinstance(x, F.Loaded)] == [language]


@pytest.mark.parametrize("path, text", NOT_A_SCRIPT)
def test_what_is_read_as_data_stays_data(path, text):
    assert not [x for x in F.code_names(path, text) if isinstance(x, F.Loaded)]
