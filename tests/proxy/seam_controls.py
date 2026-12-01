"""Import shim, so the vendored `list_crossings.py` stays byte-identical in the tree.

That file does `from seam_controls import build, final`, and the copy of the
seam controls is collected as `test_seam_controls.py`. Renaming the import would
make the file differ from the original; a four-line shim costs nothing and keeps
"verbatim" checkable by sha256. Not named `test_*`, so pytest does not collect
it twice.
"""
from test_seam_controls import build, final, wire  # noqa: F401
