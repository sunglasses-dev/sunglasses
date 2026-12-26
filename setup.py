from setuptools import setup, find_packages

setup(
    name="sunglasses",
    version="0.6.38",
    description="The input firewall for AI agents. The scanner runs on your machine. MIT.",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    url="https://sunglasses.dev",
    author="AZ",
    author_email="contact@sunglasses.dev",
    project_urls={
        "Documentation": "https://sunglasses.dev/documentations",
        "Changelog": "https://github.com/sunglasses-dev/sunglasses/blob/main/CHANGELOG.md",
        "Security policy": "https://github.com/sunglasses-dev/sunglasses/blob/main/SECURITY.md",
        "Try it in the browser": "https://sunglasses.dev/try",
        "Source": "https://github.com/sunglasses-dev/sunglasses",
        "Threat Database": "https://github.com/sunglasses-dev/sunglasses/tree/main/attack-db",
        "Issues": "https://github.com/sunglasses-dev/sunglasses/issues",
    },
    license="MIT",
    # Search terms for package indexes. Each one names something the package
    # does today: the MCP server, the Claude Code firewall hook, the scanner.
    keywords=["prompt-injection", "mcp", "mcp-server", "mcp-proxy", "ai-agent-security",
              "llm-firewall", "claude-code", "tool-poisoning", "security-scanner"],
    # tests/ carries no __init__.py today, so this changes nothing yet; it keeps
    # a future one from shipping the suite as a package (T9 ruling 47).
    packages=find_packages(exclude=["tests", "tests.*"]),
    # Claim only what CI proves. 3.8 has been EOL since Oct 2024 and was never
    # in the matrix; ">=3.8" was a claim about five versions backed by tests on
    # one. The matrix in .github/workflows/pattern-integrity.yml now covers every
    # version named here.
    python_requires=">=3.9",
    install_requires=[],
    extras_require={
        # cryptography is in dev so the receipts tests run in CI, not skip.
        "dev": ["pytest", "PyYAML", "cryptography>=41", "jsonschema"],
        "image": ["Pillow", "pytesseract"],
        "pdf": ["PyPDF2"],
        "qr": ["pyzbar", "Pillow"],
        # One name for "everything that reads a file that is not plain text".
        # The per-format extras stay for anyone who wants exactly one of them.
        "media": ["Pillow", "pytesseract", "PyPDF2", "pyzbar"],
        # Faster keyword search. Findings are the same with or without it
        # (tests/test_extension_parity.py). pyahocorasick needs Python 3.10+, so on
        # 3.9 the extra installs nothing and the scanner uses plain string search.
        "fast": ['pyahocorasick; python_version >= "3.10"'],
        "audio": ["openai-whisper"],
        "video": ["openai-whisper"],
        # Signed receipts (#172): Ed25519 from PyCA. Optional, and inert until
        # the user runs `sunglasses receipts init` (T9 ruling 11).
        "receipts": ["cryptography>=41"],
        "all": ["Pillow", "pytesseract", "PyPDF2", "pyzbar", "openai-whisper",
                "cryptography>=41"],
    },
    include_package_data=True,
    package_data={
        # sunglasses/receipts has no __init__.py and ships as package data of
        # `sunglasses`. The spec and the vectors ship with it so an outsider can
        # verify a fixture receipt without fetching either from GitHub (T9
        # ruling 47, rehearsal gap G1). Its tests and make_vectors.py are
        # pruned in MANIFEST.in (gap G2).
        "sunglasses": ["receipts/WIRE_SPEC.md", "receipts/VECTORS.json", "demo/sixty-seconds.sh"],
    },
    entry_points={
        "console_scripts": [
            "sunglasses=sunglasses.cli:main",
            "sunglasses-mcp=sunglasses.mcp:main",
        ],
    },
    classifiers=[
        # 30+ releases, a full CI suite on six Python versions, a reproducible
        # benchmark and a firewall in production use. "Alpha" understated it to
        # every package index reader; Beta is the honest rung, and Production/Stable
        # would overstate it while the API can still move in a minor.
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        # Not "OS Independent": receipts and the installer import fcntl, which
        # Windows does not have, and CI runs on Linux only. These two name
        # where it runs today: Linux in CI, macOS where it is built.
        "Operating System :: MacOS",
        "Operating System :: POSIX :: Linux",
        # One classifier per version the CI matrix actually runs
        # (.github/workflows/pattern-integrity.yml). Without these, package indexes
        # and the shields.io pyversions badge can only report "3", which tells a
        # reader nothing about what is tested.
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3 :: Only",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
)
