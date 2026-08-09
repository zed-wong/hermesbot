import sys
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from plugins.platforms.mixin.adapter import (  # noqa: E402
    MIXIN_MAX_MESSAGE_LENGTH,
    MixinAdapter,
    _strip_markdown_static,
)


def test_strip_markdown_bold():
    assert _strip_markdown_static("**bold text**") == "bold text"


def test_strip_markdown_italic():
    assert _strip_markdown_static("*italic*") == "italic"


def test_strip_markdown_code():
    assert _strip_markdown_static("`code`") == "code"


def test_strip_markdown_heading():
    assert _strip_markdown_static("# Heading") == "Heading"
    assert _strip_markdown_static("### Subheading") == "Subheading"


def test_strip_markdown_link():
    assert (
        _strip_markdown_static("[click here](https://example.com)")
        == "click here"
    )


def test_strip_markdown_image_removed():
    assert _strip_markdown_static("![alt](https://example.com/img.png)") == ""


def test_strip_markdown_code_block():
    text = '```python\nprint("hi")\n```'
    assert _strip_markdown_static(text) == 'print("hi")'


def test_strip_markdown_plain_text_unchanged():
    assert _strip_markdown_static("Hello, world!") == "Hello, world!"


def test_chunking_short_text():
    assert MixinAdapter._split_text(Mock(), "Hello", 8000) == ["Hello"]


def test_chunking_long_text_splits():
    text = "A" * 20_000

    chunks = MixinAdapter._split_text(Mock(), text, 8000)

    assert len(chunks) > 1
    assert all(len(chunk) <= 8000 for chunk in chunks)
    assert "".join(chunks) == text


def test_chunking_preserves_paragraph_boundaries():
    paragraphs = ["A" * 3000, "B" * 3000, "C" * 3000]

    chunks = MixinAdapter._split_text(Mock(), "\n\n".join(paragraphs), 5000)

    assert chunks == paragraphs


def test_chunking_empty_text():
    assert MixinAdapter._split_text(Mock(), "", 8000) == [""]


def test_max_message_length_constant():
    assert MIXIN_MAX_MESSAGE_LENGTH == 8000
